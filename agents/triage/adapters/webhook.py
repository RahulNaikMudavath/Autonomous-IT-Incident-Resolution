"""Generic webhook payload adapter preserving unmapped fields safely."""

from typing import Any

from agents.core.exceptions import AgentInputValidationError
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.normalizer import (
    finalize_normalized_incident,
    normalize_inline_text,
    normalize_reported_severity,
    normalize_string_dict,
    normalize_timestamp_utc,
)
from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


_KNOWN_KEYS: frozenset[str] = frozenset(
    {
        "title",
        "summary",
        "subject",
        "description",
        "message",
        "body",
        "details",
        "service",
        "component",
        "application",
        "host",
        "hostname",
        "node",
        "instance",
        "environment",
        "env",
        "alert_name",
        "alert",
        "alertname",
        "severity",
        "reported_severity",
        "level",
        "status",
        "state",
        "occurred_at",
        "timestamp",
        "created_at",
        "event_id",
        "id",
        "alert_id",
        "source_event_id",
        "labels",
        "tags",
        "annotations",
        "metrics",
        "logs",
        "metadata",
    }
)


class WebhookIncidentAdapter(IncidentSourceAdapter):
    """Adapts generic monitoring/ticketing webhook payloads."""

    @property
    def source_name(self) -> CanonicalIncidentSource:
        return "webhook"

    def normalize(
        self,
        *,
        incident_id: str,
        payload: dict[str, Any],
        db_incident: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        received_at: str | None = None,
    ) -> NormalizedIncident:
        del db_incident
        if not isinstance(payload, dict) or not payload:
            raise AgentInputValidationError("Webhook payload must be a non-empty JSON object.")

        title = normalize_inline_text(
            payload.get("title") or payload.get("summary") or payload.get("subject"),
            max_len=500,
        )
        if not title:
            raise AgentInputValidationError(
                "Webhook payload must include a non-empty title, summary, or subject."
            )

        raw_desc = (
            payload.get("description")
            or payload.get("message")
            or payload.get("body")
            or payload.get("details")
            or ""
        )
        warnings: list[str] = []
        meta: dict[str, Any] = {
            **dict(metadata or {}),
            **(payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}),
        }

        unmapped = {k: v for k, v in payload.items() if k not in _KNOWN_KEYS}
        if unmapped:
            meta["unmapped_fields"] = normalize_string_dict(unmapped)

        raw_labels = payload.get("labels")
        if raw_labels is None:
            raw_tags = payload.get("tags")
            if isinstance(raw_tags, list):
                raw_labels = {f"tag_{idx}": str(tag) for idx, tag in enumerate(raw_tags)}
            elif isinstance(raw_tags, dict):
                raw_labels = raw_tags
            else:
                raw_labels = {}

        raw_severity = (
            payload.get("reported_severity")
            or payload.get("severity")
            or payload.get("level")
        )
        reported_severity = normalize_reported_severity(
            raw_severity,
            warnings=warnings,
            metadata=meta,
        )
        raw_ts = (
            payload.get("occurred_at")
            or payload.get("timestamp")
            or payload.get("created_at")
        )
        occurred_at = normalize_timestamp_utc(
            raw_ts,
            field_name="occurred_at",
            warnings=warnings,
        )

        return finalize_normalized_incident(
            incident_id=incident_id,
            source="webhook",
            source_event_id=(
                payload.get("source_event_id")
                or payload.get("event_id")
                or payload.get("alert_id")
                or payload.get("id")
            ),
            title=title,
            description=str(raw_desc),
            service=(
                payload.get("service")
                or payload.get("component")
                or payload.get("application")
            ),
            host=(
                payload.get("host")
                or payload.get("hostname")
                or payload.get("node")
                or payload.get("instance")
            ),
            environment=payload.get("environment") or payload.get("env"),
            alert_name=(
                payload.get("alert_name")
                or payload.get("alertname")
                or payload.get("alert")
            ),
            reported_severity=reported_severity,
            status=payload.get("status") or payload.get("state"),
            occurred_at=occurred_at,
            received_at=received_at,
            labels=raw_labels if isinstance(raw_labels, dict) else {},
            annotations=payload.get("annotations") if isinstance(payload.get("annotations"), dict) else {},
            metrics=payload.get("metrics") or [],
            logs=payload.get("logs") or [],
            metadata=meta,
            warnings=warnings,
        )
