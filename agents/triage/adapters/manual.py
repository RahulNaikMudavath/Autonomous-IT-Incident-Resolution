"""Manual incident submission adapter."""

from typing import Any

from pydantic import ValidationError

from agents.core.exceptions import AgentInputValidationError
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.normalizer import (
    finalize_normalized_incident,
    normalize_reported_severity,
    normalize_timestamp_utc,
)
from agents.triage.schemas import (
    CanonicalIncidentSource,
    NormalizedIncident,
    TriageInputPayload,
)


class ManualIncidentAdapter(IncidentSourceAdapter):
    """Adapts strictly validated manual incident payloads."""

    @property
    def source_name(self) -> CanonicalIncidentSource:
        return "manual"

    def normalize(
        self,
        *,
        incident_id: str,
        payload: dict[str, Any],
        db_incident: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        received_at: str | None = None,
    ) -> NormalizedIncident:
        del db_incident  # Authoritative merge is applied by IncidentIngestionService.
        try:
            validated = TriageInputPayload.model_validate(payload)
        except ValidationError as exc:
            first_error = exc.errors()[0] if exc.errors() else {}
            loc = ".".join(str(p) for p in first_error.get("loc", ()))
            msg = first_error.get("msg", "Invalid triage input payload.")
            detail = f"{loc}: {msg}" if loc else msg
            raise AgentInputValidationError(f"Invalid triage input payload: {detail}") from exc

        warnings: list[str] = []
        meta: dict[str, Any] = {**dict(metadata or {}), **dict(validated.metadata)}

        raw_severity = (
            validated.reported_severity
            if validated.reported_severity is not None
            else validated.severity_hint
        )
        reported_severity = normalize_reported_severity(
            raw_severity,
            warnings=warnings,
            metadata=meta,
        )
        occurred_at = normalize_timestamp_utc(
            validated.occurred_at,
            field_name="occurred_at",
            warnings=warnings,
        )

        return finalize_normalized_incident(
            incident_id=incident_id,
            source="manual",
            source_event_id=validated.source_event_id,
            title=validated.title,
            description=validated.description,
            service=validated.service,
            host=validated.host,
            environment=validated.environment,
            alert_name=validated.alert_name,
            reported_severity=reported_severity,
            status=validated.status,
            occurred_at=occurred_at,
            received_at=received_at,
            labels=validated.labels,
            annotations=validated.annotations,
            metrics=validated.metrics if isinstance(validated.metrics, list) else [],
            logs=validated.logs,
            metadata=meta,
            warnings=warnings,
        ) if isinstance(validated.metrics, list) else finalize_normalized_incident(
            incident_id=incident_id,
            source="manual",
            source_event_id=validated.source_event_id,
            title=validated.title,
            description=validated.description,
            service=validated.service,
            host=validated.host,
            environment=validated.environment,
            alert_name=validated.alert_name,
            reported_severity=reported_severity,
            status=validated.status,
            occurred_at=occurred_at,
            received_at=received_at,
            labels=validated.labels,
            annotations=validated.annotations,
            metrics=[{"name": k, "value": v} for k, v in sorted(validated.metrics.items())],
            logs=validated.logs,
            metadata=meta,
            warnings=warnings,
        )
