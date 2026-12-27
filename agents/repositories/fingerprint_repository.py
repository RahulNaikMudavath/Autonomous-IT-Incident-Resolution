"""Repository for idempotent incident_fingerprints persistence & bounded candidate lookup."""

from datetime import datetime, timezone
from typing import Any, Sequence
import uuid

from backend.app.db.database import db_session, immediate_tx


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class IncidentFingerprintRepository:
    """Data access object for versioned incident_fingerprints using SQLite helpers."""

    def upsert_fingerprints(self, rows: Sequence[dict[str, Any]]) -> int:
        """Idempotently upsert fingerprint rows within a single BEGIN IMMEDIATE transaction."""
        if not rows:
            return 0
        now_iso = _utc_now_iso()
        with immediate_tx() as conn:
            for row in rows:
                conn.execute(
                    """
                    INSERT INTO incident_fingerprints (
                        id, incident_id, authorized_scope_id, fingerprint_type,
                        fingerprint_version, fingerprint_hash, fingerprint_completeness,
                        identity_provenance, source_system, source_integration_id,
                        environment, service_identity, resource_identity,
                        occurrence_timestamp, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id, authorized_scope_id, fingerprint_type, fingerprint_version)
                    DO UPDATE SET
                        fingerprint_hash = excluded.fingerprint_hash,
                        fingerprint_completeness = excluded.fingerprint_completeness,
                        identity_provenance = excluded.identity_provenance,
                        source_system = excluded.source_system,
                        source_integration_id = excluded.source_integration_id,
                        environment = excluded.environment,
                        service_identity = excluded.service_identity,
                        resource_identity = excluded.resource_identity,
                        occurrence_timestamp = excluded.occurrence_timestamp,
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(row.get("id") or uuid.uuid4()),
                        str(row["incident_id"]),
                        str(row.get("authorized_scope_id") or "default"),
                        str(row["fingerprint_type"]),
                        str(row["fingerprint_version"]),
                        str(row["fingerprint_hash"]),
                        float(row.get("fingerprint_completeness", 0.0)),
                        str(row.get("identity_provenance") or "unknown"),
                        row.get("source_system"),
                        row.get("source_integration_id"),
                        row.get("environment"),
                        row.get("service_identity"),
                        row.get("resource_identity"),
                        row.get("occurrence_timestamp"),
                        now_iso,
                        now_iso,
                    ),
                )
        return len(rows)

    def get_fingerprints_for_incident(
        self,
        incident_id: str,
        *,
        authorized_scope_id: str = "default",
    ) -> list[dict[str, Any]]:
        with db_session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incident_fingerprints
                WHERE incident_id = ? AND authorized_scope_id = ?
                ORDER BY fingerprint_type ASC, fingerprint_version ASC
                """,
                (incident_id, authorized_scope_id),
            ).fetchall()
        return [dict(r) for r in rows]

    def count_fingerprints(self, *, authorized_scope_id: str | None = None) -> int:
        with db_session() as conn:
            if authorized_scope_id:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT incident_id) AS cnt FROM incident_fingerprints WHERE authorized_scope_id = ?",
                    (authorized_scope_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(DISTINCT incident_id) AS cnt FROM incident_fingerprints"
                ).fetchone()
        return int(row["cnt"]) if row else 0

    def count_incidents(self) -> int:
        with db_session() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM incidents").fetchone()
        return int(row["cnt"]) if row else 0

    def retrieve_candidate_ids(
        self,
        *,
        exclude_incident_id: str,
        authorized_scope_id: str = "default",
        fingerprint_version: str = "1.0.0",
        source_event_hash: str | None = None,
        occurrence_hash: str | None = None,
        alert_condition_hash: str | None = None,
        incident_signature_hash: str | None = None,
        service_identity: str | None = None,
        environment: str | None = None,
        limit: int = 100,
    ) -> tuple[list[str], bool, list[str]]:
        """Bounded, multi-strategy indexed candidate retrieval excluding self."""
        cap = max(1, min(1000, int(limit)))
        ordered_ids: list[str] = []
        seen: set[str] = {exclude_incident_id}
        strategies: list[str] = []
        truncated = False

        def _add_rows(rows: list[Any], strategy: str) -> None:
            nonlocal truncated
            strategies.append(strategy)
            if len(rows) > cap:
                truncated = True
            for r in rows:
                inc_id = str(r["incident_id"])
                if inc_id in seen:
                    continue
                if len(ordered_ids) >= cap:
                    truncated = True
                    break
                seen.add(inc_id)
                ordered_ids.append(inc_id)

        with db_session() as conn:
            # Strategy 1: Exact source_event fingerprint
            if source_event_hash:
                rows = conn.execute(
                    """
                    SELECT DISTINCT incident_id FROM incident_fingerprints
                    WHERE authorized_scope_id = ?
                      AND fingerprint_type = 'source_event'
                      AND fingerprint_version = ?
                      AND fingerprint_hash = ?
                      AND incident_id != ?
                    ORDER BY occurrence_timestamp ASC, incident_id ASC
                    LIMIT ?
                    """,
                    (authorized_scope_id, fingerprint_version, source_event_hash, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "source_event_hash")

            # Strategy 2: Occurrence / alert_condition fingerprints
            if occurrence_hash and len(ordered_ids) < cap:
                rows = conn.execute(
                    """
                    SELECT DISTINCT incident_id FROM incident_fingerprints
                    WHERE authorized_scope_id = ?
                      AND fingerprint_type = 'occurrence'
                      AND fingerprint_version = ?
                      AND fingerprint_hash = ?
                      AND incident_id != ?
                    ORDER BY occurrence_timestamp ASC, incident_id ASC
                    LIMIT ?
                    """,
                    (authorized_scope_id, fingerprint_version, occurrence_hash, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "occurrence_hash")

            if alert_condition_hash and len(ordered_ids) < cap:
                rows = conn.execute(
                    """
                    SELECT DISTINCT incident_id FROM incident_fingerprints
                    WHERE authorized_scope_id = ?
                      AND fingerprint_type = 'alert_condition'
                      AND fingerprint_version = ?
                      AND fingerprint_hash = ?
                      AND incident_id != ?
                    ORDER BY occurrence_timestamp DESC, incident_id ASC
                    LIMIT ?
                    """,
                    (authorized_scope_id, fingerprint_version, alert_condition_hash, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "alert_condition_hash")

            # Strategy 3: Incident signature fingerprint
            if incident_signature_hash and len(ordered_ids) < cap:
                rows = conn.execute(
                    """
                    SELECT DISTINCT incident_id FROM incident_fingerprints
                    WHERE authorized_scope_id = ?
                      AND fingerprint_type = 'incident_signature'
                      AND fingerprint_version = ?
                      AND fingerprint_hash = ?
                      AND incident_id != ?
                    ORDER BY occurrence_timestamp DESC, incident_id ASC
                    LIMIT ?
                    """,
                    (authorized_scope_id, fingerprint_version, incident_signature_hash, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "incident_signature_hash")

            # Strategy 4: Compatible service/environment indexed lookup on incidents table
            # (covers historical incidents that have not yet been backfilled).
            if service_identity and len(ordered_ids) < cap:
                rows = conn.execute(
                    """
                    SELECT id AS incident_id FROM incidents
                    WHERE LOWER(service) = LOWER(?)
                      AND id != ?
                    ORDER BY opened_at DESC, id ASC
                    LIMIT ?
                    """,
                    (service_identity, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "service_lookup")
            elif environment and len(ordered_ids) < cap:
                rows = conn.execute(
                    """
                    SELECT DISTINCT incident_id FROM incident_fingerprints
                    WHERE authorized_scope_id = ?
                      AND environment = ?
                      AND incident_id != ?
                    ORDER BY occurrence_timestamp DESC, incident_id ASC
                    LIMIT ?
                    """,
                    (authorized_scope_id, environment, exclude_incident_id, cap + 1),
                ).fetchall()
                _add_rows(rows, "environment_lookup")

        return ordered_ids, truncated, strategies

    def load_incidents_by_ids(self, incident_ids: Sequence[str]) -> list[dict[str, Any]]:
        if not incident_ids:
            return []
        placeholders = ",".join("?" for _ in incident_ids)
        with db_session() as conn:
            rows = conn.execute(
                f"SELECT * FROM incidents WHERE id IN ({placeholders}) ORDER BY opened_at ASC, id ASC",
                list(incident_ids),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_incidents_batch(self, *, offset: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        with db_session() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY opened_at ASC, id ASC LIMIT ? OFFSET ?",
                (max(1, int(limit)), max(0, int(offset))),
            ).fetchall()
        return [dict(r) for r in rows]
