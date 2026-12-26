"""Reusable incident ingestion & normalization service for Agent 01 (Step 1.2)."""

from typing import Any

from agents.core.exceptions import AgentIncidentNotFoundError, AgentInputValidationError
from agents.repositories.execution_repository import AgentExecutionRepository
from agents.triage.adapters import (
    AlertmanagerIncidentAdapter,
    DatabaseIncidentAdapter,
    IncidentSourceAdapter,
    ManualIncidentAdapter,
    SimulationIncidentAdapter,
    WebhookIncidentAdapter,
)
from agents.triage.normalizer import (
    deduplicate_warnings,
    merge_with_authoritative_incident,
    normalize_source,
    validate_nesting_depth,
)
from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


class IncidentIngestionService:
    """Routes raw incident inputs through source adapters and authoritative DB merging."""

    def __init__(
        self,
        *,
        repository: AgentExecutionRepository | None = None,
        adapters: dict[CanonicalIncidentSource, IncidentSourceAdapter] | None = None,
    ) -> None:
        self.repository = repository if repository is not None else AgentExecutionRepository()
        if adapters is not None:
            self.adapters = dict(adapters)
        else:
            self.adapters = {
                "database": DatabaseIncidentAdapter(),
                "manual": ManualIncidentAdapter(),
                "alertmanager": AlertmanagerIncidentAdapter(),
                "webhook": WebhookIncidentAdapter(),
                "simulation": SimulationIncidentAdapter(),
            }

    def select_adapter(self, source: str) -> tuple[CanonicalIncidentSource, IncidentSourceAdapter]:
        """Resolve a canonical source identifier and return its registered adapter."""
        canonical = normalize_source(source)
        adapter = self.adapters.get(canonical)
        if adapter is None:
            raise AgentInputValidationError(f"No ingestion adapter registered for source '{canonical}'.")
        return canonical, adapter

    def load_authoritative_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Read-only fetch of authoritative incident fields from the database."""
        try:
            return self.repository.get_incident_by_id(incident_id)
        except Exception:
            # Isolated unit tests may invoke the agent without an initialized DB.
            return None

    def ingest_and_normalize(
        self,
        *,
        incident_id: str,
        source: str,
        payload: dict[str, Any],
        metadata: dict[str, Any] | None = None,
        db_incident: dict[str, Any] | None = None,
        received_at: str | None = None,
        require_db_incident: bool = False,
    ) -> NormalizedIncident:
        """Validate, normalize via source adapter, and protect authoritative DB fields."""
        if not isinstance(payload, dict):
            raise AgentInputValidationError("Incident payload must be a JSON object.")
        if metadata is not None and not isinstance(metadata, dict):
            raise AgentInputValidationError("Incident metadata must be a JSON object.")

        validate_nesting_depth(payload)
        if metadata:
            validate_nesting_depth(metadata)

        canonical_source, adapter = self.select_adapter(source)

        authoritative_row = db_incident
        if authoritative_row is None:
            authoritative_row = self.load_authoritative_incident(incident_id)

        if authoritative_row is None and (require_db_incident or canonical_source == "database"):
            raise AgentIncidentNotFoundError(
                f"Authoritative incident record '{incident_id}' not found."
            )

        normalized = adapter.normalize(
            incident_id=incident_id,
            payload=payload,
            db_incident=authoritative_row,
            metadata=metadata,
            received_at=received_at,
        )

        if authoritative_row is not None:
            normalized = merge_with_authoritative_incident(normalized, authoritative_row)
        else:
            warnings = deduplicate_warnings(
                [
                    *normalized.normalization_warnings,
                    "Authoritative database incident record was not available; DB merge skipped.",
                ]
            )
            normalized = normalized.model_copy(update={"normalization_warnings": warnings})

        return NormalizedIncident.model_validate(normalized.model_dump())
