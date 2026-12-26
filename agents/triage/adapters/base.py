"""Base interface for Agent 01 incident source adapters."""

from abc import ABC, abstractmethod
from typing import Any

from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


class IncidentSourceAdapter(ABC):
    """Converts source-specific incident payloads into NormalizedIncident."""

    @property
    @abstractmethod
    def source_name(self) -> CanonicalIncidentSource:
        """Canonical source identifier handled by this adapter."""

    @abstractmethod
    def normalize(
        self,
        *,
        incident_id: str,
        payload: dict[str, Any],
        db_incident: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        received_at: str | None = None,
    ) -> NormalizedIncident:
        """Validate and transform a source-specific payload into NormalizedIncident."""
