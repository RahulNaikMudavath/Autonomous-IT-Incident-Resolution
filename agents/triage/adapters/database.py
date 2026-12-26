"""Database incident source adapter reading authoritative SQLite rows."""

import json
from typing import Any

from agents.core.exceptions import AgentIncidentNotFoundError
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.normalizer import (
    finalize_normalized_incident,
    normalize_inline_text,
    normalize_reported_severity,
    normalize_timestamp_utc,
)
from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


class DatabaseIncidentAdapter(IncidentSourceAdapter):
    """Adapts an existing AegisOps database incident record."""

    @property
    def source_name(self) -> CanonicalIncidentSource:
        return "database"

    def normalize(
        self,
        *,
        incident_id: str,
        payload: dict[str, Any],
        db_incident: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        received_at: str | None = None,
    ) -> NormalizedIncident:
        if db_incident is None:
            raise AgentIncidentNotFoundError(
                f"Authoritative database record not found for incident '{incident_id}'."
            )

        warnings: list[str] = []
        meta: dict[str, Any] = dict(metadata or {})

        raw_evidence = db_incident.get("evidence_json")
        evidence: dict[str, Any] = {}
        if isinstance(raw_evidence, str) and raw_evidence.strip():
            try:
                parsed = json.loads(raw_evidence)
                if isinstance(parsed, dict):
                    evidence = parsed
            except json.JSONDecodeError:
                warnings.append("Stored evidence_json could not be parsed.")
        elif isinstance(raw_evidence, dict):
            evidence = raw_evidence

        title = db_incident.get("title") or f"Incident {incident_id}"
        description = db_incident.get("summary_text") or db_incident.get("title") or ""
        service = normalize_inline_text(db_incident.get("service"))
        service_detail = normalize_inline_text(db_incident.get("service_detail"))
        host = normalize_inline_text(payload.get("host")) if payload else None
        if not host and evidence.get("host"):
            host = normalize_inline_text(evidence.get("host"))

        reported_severity = normalize_reported_severity(
            db_incident.get("severity"),
            warnings=warnings,
            metadata=meta,
        )
        occurred_at = normalize_timestamp_utc(
            db_incident.get("opened_at"),
            field_name="opened_at",
            warnings=warnings,
        )

        # Warn if caller attempted to inject overriding values on a database-source request.
        for field in ("title", "service", "status", "severity", "reported_severity"):
            if field in (payload or {}) and payload[field] is not None:
                warnings.append(
                    f"Request payload field '{field}' ignored in favor of authoritative database record."
                )

        if service_detail:
            meta["service_detail"] = service_detail
        if db_incident.get("assigned_agent"):
            meta["assigned_agent"] = str(db_incident["assigned_agent"])
        if db_incident.get("execution_mode"):
            meta["execution_mode"] = str(db_incident["execution_mode"])
        if db_incident.get("is_simulated") is not None:
            meta["simulated"] = bool(db_incident["is_simulated"])

        runbook = evidence.get("runbook")
        annotations: dict[str, Any] = {}
        if isinstance(runbook, dict) and runbook.get("id"):
            annotations["runbook_id"] = str(runbook["id"])

        return finalize_normalized_incident(
            incident_id=str(db_incident["id"]),
            source="database",
            source_event_id=db_incident.get("alert_fingerprint"),
            title=str(title),
            description=str(description),
            service=service,
            host=host,
            environment=None,
            alert_name=None,
            reported_severity=reported_severity,
            status=db_incident.get("status"),
            occurred_at=occurred_at,
            received_at=received_at,
            labels={},
            annotations=annotations,
            metrics=evidence.get("metrics") or [],
            logs=evidence.get("logs") or [],
            metadata=meta,
            warnings=warnings,
        )
