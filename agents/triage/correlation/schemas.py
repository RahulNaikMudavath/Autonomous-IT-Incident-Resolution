"""Typed, versioned Pydantic schemas for Step 1.6 Incident Correlation."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.correlation.enums import (
    CompatibilityOutcome,
    CorrelationConfidenceLevel,
    CorrelationDecision,
    CoverageStatus,
    FreshnessState,
    RelationshipDirection,
    RelationshipType,
    ReviewReasonCode,
    SourceAvailabilityStatus,
)
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.schemas import DeduplicationResult
from agents.triage.schemas import NormalizedIncident

CORRELATION_SCHEMA_VERSION = "1.0"


class DependencyEdge(BaseModel):
    """Directed service dependency edge: source_service_id DEPENDS ON target_service_id."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_service_id: str = Field(min_length=1, max_length=128)
    target_service_id: str = Field(min_length=1, max_length=128)
    dependency_type: str = "http_api"
    criticality: str = "medium"
    scope_id: str = "default"
    environment: str | None = None
    verification_status: IdentityVerificationStatus = IdentityVerificationStatus.REPORTED
    reliability: float = Field(default=0.8, ge=0.0, le=1.0)
    evidence_source: str = "configuration"
    valid_from: str | None = None
    valid_until: str | None = None
    last_verified_at: str | None = None


class TopologyLink(BaseModel):
    """Infrastructure topology link between two resources/services."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_resource_id: str = Field(min_length=1, max_length=128)
    target_resource_id: str = Field(min_length=1, max_length=128)
    relationship_type: str = "runs_on"
    scope_id: str = "default"
    environment: str | None = None
    verification_status: IdentityVerificationStatus = IdentityVerificationStatus.REPORTED
    reliability: float = Field(default=0.8, ge=0.0, le=1.0)
    evidence_source: str = "topology"
    last_verified_at: str | None = None


class ChangeEvent(BaseModel):
    """Verified or reported change event (deployment, config, infra, cert, etc.)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    change_event_id: str = Field(min_length=1, max_length=128)
    change_type: str = Field(min_length=1, max_length=64)
    affected_resource_id: str = Field(min_length=1, max_length=128)
    scope_id: str = "default"
    environment: str | None = None
    occurred_at: str = Field(min_length=1, max_length=64)
    source: str = "change_management"
    verification_status: IdentityVerificationStatus = IdentityVerificationStatus.REPORTED
    reliability: float = Field(default=0.8, ge=0.0, le=1.0)


class CorrelationEvidence(BaseModel):
    """Traceable, sanitized correlation evidence entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    factor: str
    source_field: str
    summary: str = Field(min_length=1, max_length=400)
    verification_status: IdentityVerificationStatus = IdentityVerificationStatus.UNKNOWN
    reliability: float = Field(default=0.0, ge=0.0, le=1.0)
    rule_id: str | None = None
    temporal_valid: bool = True


class FactorScores(BaseModel):
    """Per-factor correlation scores (None means unavailable, never negative)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    temporal: float | None = Field(default=None, ge=0.0, le=1.0)
    dependency: float | None = Field(default=None, ge=0.0, le=1.0)
    topology: float | None = Field(default=None, ge=0.0, le=1.0)
    symptom: float | None = Field(default=None, ge=0.0, le=1.0)
    identity: float | None = Field(default=None, ge=0.0, le=1.0)
    change_event: float | None = Field(default=None, ge=0.0, le=1.0)


class ScoreBreakdown(BaseModel):
    """Missing-evidence-aware weighted score decomposition."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    observed_weighted_contribution: float = Field(ge=0.0, le=1.0)
    available_weight: float = Field(ge=0.0, le=1.0)
    missing_weight: float = Field(ge=0.0, le=1.0)
    normalized_score: float = Field(ge=0.0, le=1.0)
    min_plausible_score: float = Field(ge=0.0, le=1.0)
    max_plausible_score: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    verified_evidence_coverage: float = Field(ge=0.0, le=1.0)
    strict_verified_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    reliability_adjusted_coverage: float = Field(default=0.0, ge=0.0, le=1.0)


class ConfidenceBreakdown(BaseModel):
    """Transparent engineering confidence decomposition (not a calibrated probability)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_coverage: float = Field(ge=0.0, le=1.0)
    evidence_reliability: float = Field(ge=0.0, le=1.0)
    relationship_consistency: float = Field(ge=0.0, le=1.0)
    temporal_consistency: float = Field(ge=0.0, le=1.0)
    completeness: float = Field(ge=0.0, le=1.0)
    raw_score: float = Field(ge=0.0, le=1.0)
    final_score: float = Field(ge=0.0, le=1.0)
    penalties_applied: list[str] = Field(default_factory=list)
    basis: Literal[
        "POSITIVE_SUPPORT",
        "NEGATIVE_ABSENCE",
        "AMBIGUITY",
        "INSUFFICIENT",
        "DISABLED",
    ]
    explanation: str


class CompatibilityCheckResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    check_name: str
    outcome: CompatibilityOutcome
    hard_block: bool = True
    detail: str


class RejectedCandidateDiagnostic(BaseModel):
    """Bounded diagnostic for a rejected candidate (never contains unauthorized IDs)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    candidate_incident_id: str
    compatibility_check: str
    reason_code: str
    applied_rule_ids: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    explanation: str


class RelationshipRecommendation(BaseModel):
    """Recommended relationship between the current incident and a candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    edge_id: str
    incident_id: str
    relationship_types: list[RelationshipType] = Field(default_factory=list)
    direction: RelationshipDirection
    decision: CorrelationDecision
    correlation_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_level: CorrelationConfidenceLevel
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    verified_evidence_coverage: float = Field(ge=0.0, le=1.0)
    strict_verified_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    reliability_adjusted_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence_breakdown: ConfidenceBreakdown | None = None
    freshness_state: FreshnessState = FreshnessState.UNKNOWN
    temporal_difference_seconds: float | None = None
    dependency_path: list[str] = Field(default_factory=list)
    shared_components: list[str] = Field(default_factory=list)
    change_event_ids: list[str] = Field(default_factory=list)
    factor_scores: FactorScores
    score_breakdown: ScoreBreakdown
    applied_rules: list[str] = Field(default_factory=list)
    supporting_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    negative_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    contradictory_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    decision_rationale: str = ""
    requires_human_review: bool = True
    review_reasons: list[ReviewReasonCode] = Field(default_factory=list)
    relationship_status: Literal["RECOMMENDED"] = "RECOMMENDED"
    explanation: str


class IncidentGraphEdge(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    edge_id: str
    source_incident_id: str
    target_incident_id: str
    relationship_types: list[RelationshipType]
    direction: RelationshipDirection
    correlation_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    applied_rules: list[str] = Field(default_factory=list)
    supporting_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    contradictory_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    policy_version: str
    relationship_status: Literal["RECOMMENDED"] = "RECOMMENDED"
    assessed_at: str


class RetrievalStrategyStatus(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    strategy: str
    status: Literal["EXECUTED", "SKIPPED", "UNAVAILABLE", "EMPTY", "TRUNCATED"]
    count: int = Field(default=0, ge=0)
    budget: int = Field(default=0, ge=0)
    reason: str | None = None


class CandidateRetrievalSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    retrieved: int = Field(ge=0)
    evaluated: int = Field(ge=0)
    rejected: int = Field(ge=0)
    skipped: int = Field(ge=0)
    candidate_limit: int = Field(ge=1)
    truncated: bool = False
    search_scope: str = "default"
    retrieval_strategies: list[str] = Field(default_factory=list)
    strategy_statuses: list[RetrievalStrategyStatus] = Field(default_factory=list)
    completeness_reasons: list[str] = Field(default_factory=list)
    query_count: int = Field(default=0, ge=0)
    coverage_status: CoverageStatus = CoverageStatus.PARTIAL
    warnings: list[str] = Field(default_factory=list)


class CascadeAnalysis(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    potential_cascade_detected: bool = False
    cascade_id: str | None = None
    members: list[str] = Field(default_factory=list)
    propagation_direction: str | None = None
    propagation_paths: list[list[str]] = Field(default_factory=list)
    timeline: list[dict[str, str | None]] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    missing_information: list[str] = Field(default_factory=list)
    requires_human_review: bool = True


class CorrelationGroup(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    group_id: str
    members: list[str] = Field(default_factory=list)
    representative_incident_id: str
    edges: list[IncidentGraphEdge] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    coherence_score: float = Field(ge=0.0, le=1.0)
    shared_services: list[str] = Field(default_factory=list)
    shared_resources: list[str] = Field(default_factory=list)
    timeline: list[dict[str, str | None]] = Field(default_factory=list)
    root_cause_candidate_ids: list[str] = Field(default_factory=list)
    requires_human_review: bool = True


class RootCauseCandidate(BaseModel):
    """Preliminary root cause hypothesis (never a definitive diagnosis)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    candidate_id: str
    candidate_type: Literal["INCIDENT", "RESOURCE"] = "INCIDENT"
    ranking_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    supporting_evidence: list[str] = Field(default_factory=list)
    contradictory_evidence: list[str] = Field(default_factory=list)
    explanation: str
    missing_information: list[str] = Field(default_factory=list)
    hypothesis_label: Literal["POTENTIAL_ROOT_CAUSE_HYPOTHESIS"] = "POTENTIAL_ROOT_CAUSE_HYPOTHESIS"
    requires_human_review: bool = True


class CorrelationInput(BaseModel):
    """Internal typed input to CorrelationEngine (never exposed as raw API body)."""

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")

    normalized_incident: NormalizedIncident
    classification: ClassificationResult | None = None
    assessment: SeverityPriorityAssessment | None = None
    deduplication: DeduplicationResult | None = None
    authorized_scope_id: str = "default"
    actor_id: str = "system"
    assessed_at: datetime | None = None


class CorrelationResult(BaseModel):
    """Top-level Step 1.6 correlation recommendation contract."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CORRELATION_SCHEMA_VERSION
    policy_version: str
    decision: CorrelationDecision
    correlation_score: float | None = Field(default=None, ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_level: CorrelationConfidenceLevel
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    verified_evidence_coverage: float = Field(ge=0.0, le=1.0)
    strict_verified_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    reliability_adjusted_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence_breakdown: ConfidenceBreakdown | None = None
    dependency_availability: SourceAvailabilityStatus = SourceAvailabilityStatus.UNKNOWN
    topology_availability: SourceAvailabilityStatus = SourceAvailabilityStatus.UNKNOWN
    change_event_availability: SourceAvailabilityStatus = SourceAvailabilityStatus.UNKNOWN
    dependency_freshness: FreshnessState = FreshnessState.UNKNOWN
    topology_freshness: FreshnessState = FreshnessState.UNKNOWN
    negative_evidence: list[CorrelationEvidence] = Field(default_factory=list)
    contradictions: list[CorrelationEvidence] = Field(default_factory=list)
    diagnostics: dict[str, Any] | None = None
    related_incident_ids: list[str] = Field(default_factory=list)
    possible_incident_ids: list[str] = Field(default_factory=list)
    relationships: list[RelationshipRecommendation] = Field(default_factory=list)
    relationship_graph: list[IncidentGraphEdge] = Field(default_factory=list)
    candidate_summary: CandidateRetrievalSummary
    rejected_candidates: list[RejectedCandidateDiagnostic] = Field(default_factory=list)
    correlation_group: CorrelationGroup | None = None
    cascade_analysis: CascadeAnalysis = Field(default_factory=CascadeAnalysis)
    root_cause_candidates: list[RootCauseCandidate] = Field(default_factory=list)
    root_cause_ambiguous: bool = False
    missing_fields: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    requires_human_review: bool = True
    review_reasons: list[ReviewReasonCode] = Field(default_factory=list)
    explanation: str
    assessed_at: str
