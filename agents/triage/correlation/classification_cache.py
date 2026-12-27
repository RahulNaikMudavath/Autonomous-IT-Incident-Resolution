"""Thread-safe, bounded, scope-isolated classification cache for correlation (Step 1.6.1)."""

from collections import OrderedDict
import hashlib
import json
import threading
import time

from agents.triage.classification.schemas import ClassificationResult
from agents.triage.schemas import NormalizedIncident


def content_fingerprint_for(incident: NormalizedIncident) -> str:
    """Compute deterministic SHA-256 fingerprint of classification-relevant incident content."""
    payload = {
        "title": incident.title,
        "description": incident.description,
        "service": incident.service,
        "host": incident.host,
        "environment": incident.environment,
        "alert_name": incident.alert_name,
        "labels": incident.labels,
        "annotations": incident.annotations,
        "metrics": incident.metrics,
        "logs": incident.logs,
    }
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class BoundedClassificationCache:
    """LRU + TTL cache keyed by scope, incident ID, content fingerprint, and versions.

    Never shares entries across authorization scopes and never caches disabled
    or failed classification attempts.
    """

    def __init__(self, *, max_size: int = 2048, ttl_seconds: int = 300) -> None:
        self._max_size = max(0, int(max_size))
        self._ttl_seconds = max(1, int(ttl_seconds))
        self._lock = threading.Lock()
        self._store: OrderedDict[tuple[str, ...], tuple[float, ClassificationResult]] = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def configure(self, *, max_size: int, ttl_seconds: int) -> None:
        with self._lock:
            self._max_size = max(0, int(max_size))
            self._ttl_seconds = max(1, int(ttl_seconds))
            if self._max_size == 0:
                self._store.clear()
            else:
                while len(self._store) > self._max_size:
                    self._store.popitem(last=False)
                    self._evictions += 1

    def _key(
        self,
        *,
        authorized_scope_id: str,
        incident_id: str,
        content_hash: str,
        policy_version: str,
        ruleset_version: str,
        taxonomy_version: str,
    ) -> tuple[str, ...]:
        return (
            authorized_scope_id,
            incident_id,
            content_hash,
            policy_version,
            ruleset_version,
            taxonomy_version,
        )

    def get(
        self,
        *,
        authorized_scope_id: str,
        incident_id: str,
        content_hash: str,
        policy_version: str,
        ruleset_version: str,
        taxonomy_version: str,
    ) -> ClassificationResult | None:
        if self._max_size <= 0:
            with self._lock:
                self._misses += 1
            return None
        key = self._key(
            authorized_scope_id=authorized_scope_id,
            incident_id=incident_id,
            content_hash=content_hash,
            policy_version=policy_version,
            ruleset_version=ruleset_version,
            taxonomy_version=taxonomy_version,
        )
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            expires_at, result = entry
            if now >= expires_at:
                del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return result

    def put(
        self,
        *,
        authorized_scope_id: str,
        incident_id: str,
        content_hash: str,
        policy_version: str,
        ruleset_version: str,
        taxonomy_version: str,
        result: ClassificationResult,
    ) -> None:
        if self._max_size <= 0:
            return
        if result.classification_status == "DISABLED":
            return
        key = self._key(
            authorized_scope_id=authorized_scope_id,
            incident_id=incident_id,
            content_hash=content_hash,
            policy_version=policy_version,
            ruleset_version=ruleset_version,
            taxonomy_version=taxonomy_version,
        )
        expires_at = time.monotonic() + self._ttl_seconds
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, result)
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)
                self._evictions += 1

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size": len(self._store),
                "max_size": self._max_size,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            self._hits = 0
            self._misses = 0
            self._evictions = 0
