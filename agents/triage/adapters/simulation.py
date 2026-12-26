"""Simulated incident payload adapter."""

from typing import Any

from agents.core.exceptions import AgentInputValidationError
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.normalizer import (
    finalize_normalized_incident,
    normalize_inline_text,
    normalize_reported_severity,
    normalize_timestamp_utc,
)
from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


class SimulationIncidentAdapter(IncidentSourceAdapter):
    """Adapts AegisOps simulator payloads into NormalizedIncident."""

    @property
    def source_name(self) -> CanonicalIncidentSource:
        return "simulation"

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
            raise AgentInputValidationError("Simulation payload must be a non-empty JSON object.")

        title = normalize_inline_text(payload.get("title"), max_len=500)
        scenario_key = normalize_inline_text(payload.get("scenario_key"), max_len=128)
        if not title and scenario_key:
            title = f"Simulated scenario: {scenario_key}"
        if not title:
            raise AgentInputValidationError(
                "Simulation payload must include a non-empty 'title' or 'scenario_key'."
            )

        warnings: list[str] = []
        meta: dict[str, Any] = {
            **dict(metadata or {}),
            **(payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}),
            "simulated": True,
        }
        if scenario_key:
            meta["scenario_key"] = scenario_key
        if "require_human_approval" in payload:
            meta["require_human_approval"] = bool(payload["require_human_approval"])

        reported_severity = normalize_reported_severity(
            payload.get("reported_severity") or payload.get("severity"),
            warnings=warnings,
            metadata=meta,
        )
        occurred_at = normalize_timestamp_utc(
            payload.get("occurred_at") or payload.get("timestamp"),
            field_name="occurred_at",
            warnings=warnings,
        )

        return finalize_normalized_incident(
            incident_id=incident_id,
            source="simulation",
            source_event_id=(
                payload.get("source_event_id")
                or payload.get("simulation_id")
                or payload.get("sim_id")
            ),
            title=title,
            description=str(payload.get("description") or ""),
            service=payload.get("service") or payload.get("target_service"),
            host=payload.get("host") or payload.get("hostname"),
            environment=payload.get("environment") or payload.get("env"),
            alert_name=payload.get("alert_name") or scenario_key,
            reported_severity=reported_severity,
            status=payload.get("status"),
            occurred_at=occurred_at,
            received_at=received_at,
            labels=payload.get("labels") if isinstance(payload.get("labels"), dict) else {},
            annotations=payload.get("annotations") if isinstance(payload.get("annotations"), dict) else {},
            metrics=payload.get("metrics") or [],
            logs=payload.get("logs") or [],
            metadata=meta,
            warnings=warnings,
        )
