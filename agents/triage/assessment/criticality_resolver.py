"""Configuration-driven service criticality resolver (no hardcoded DEMO names)."""

from agents.triage.assessment.enums import ServiceCriticalityTier
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    ServiceCriticalityResolution,
    ServiceMetadataInput,
)
from agents.triage.schemas import NormalizedIncident


def resolve_service_criticality(
    incident: NormalizedIncident,
    policy: AssessmentPolicy,
    service_metadata: ServiceMetadataInput | None = None,
) -> ServiceCriticalityResolution:
    """Resolve service tier from explicit trusted inventory/config only."""
    entry = service_metadata
    source = "trusted_service_inventory"

    if entry is None and incident.service:
        key = incident.service.strip().lower()
        entry = policy.service_inventory.get(key)
        source = "configured_service_inventory"

    if entry is not None and entry.criticality != ServiceCriticalityTier.UNKNOWN:
        return ServiceCriticalityResolution(
            tier=entry.criticality,
            score=policy.criticality_scores.get(entry.criticality),
            verified=True,
            source=source,
        )

    return ServiceCriticalityResolution(
        tier=ServiceCriticalityTier.UNKNOWN,
        score=None,
        verified=False,
        source="unavailable",
    )
