"""Versioned Pydantic schemas for Step 1.5 Incident Deduplication."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agents.triage.deduplication.enums import (
    DeduplicationConfidenceLevel,
    DeduplicationDecision,
    DeduplicationMatchMethod,
    FingerprintType,
    IdentityVerificationStatus,
    LifecycleGroup,
    RejectionReasonCode,
    ResourceType,
    SourceEventStatus,
)

DEDUPLICATION_SCHEMA_VERSION = "1.0"
FINGERPRINT_VERSION = "1.0.0"


class FingerprintRecord(BaseModel):
    """Canonical versioned SHA-256 fingerprint metadata (never contains secrets)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    fingerprint_type: FingerprintType
    fingerprint_version: str = FINGERPRINT_VERSION
    fingerprint_hash: str = Field(min_length=64, max_length=64)
    completeness: float = Field(ge=0.0, le=1.0)
    provenance: str = Field(min_length=1, max_length=120)
    fields_included: list[str] = Field(default_factory=list)


class FingerprintBundle(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    source_event: FingerprintRecord | None = None
    alert_condition: FingerprintRecord | None = None
    incident_signature: FingerprintRecord | None = None
    occurrence: FingerprintRecord | None = None


class ResolvedAttribute(BaseModel):
    """Typed identity attribute with explicit provenance and verification state."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    value: str | None = None
    resource_type: ResourceType = ResourceType.UNKNOWN
    source_field: str = "unavailable"
    resolution_method: str = "none"
    trust_level: str = "NONE"
    verification_status: IdentityVerificationStatus = IdentityVerificationStatus.UNKNOWN
    evidence: str | None = None
    reliability: float = Field(default=0.0, ge=0.0, le=1.0)


class ResolvedIdentity(BaseModel):
    """Trusted identity attributes extracted from authoritative fields."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str
    authorized_scope_id: str = "default"
    source_system: str = "unknown"
    source_integration_id: str | None = None
    source_event_id: str | None = None
    source_alert_fingerprint: str | None = None
    occurrence_id: str | None = None
    alert_name: str | None = None
    service_identity: str | None = None
    host_identity: str | None = None
    resource_identity: str | None = None
    resource_type: str | None = None
    resource_verified: bool = False
    resource_verification_status: IdentityVerificationStatus = IdentityVerificationStatus.UNKNOWN
    environment: str | None = None
    environment_verified: bool = False
    environment_verification_status: IdentityVerificationStatus = IdentityVerificationStatus.UNKNOWN
    cluster: str | None = None
    namespace: str | None = None
    region: str | None = None
    pod_identity: str | None = None
    service_detail: ResolvedAttribute = Field(default_factory=ResolvedAttribute)
    resource_detail: ResolvedAttribute = Field(default_factory=ResolvedAttribute)
    environment_detail: ResolvedAttribute = Field(default_factory=ResolvedAttribute)
    lifecycle_group: LifecycleGroup = LifecycleGroup.UNKNOWN
    raw_status: str | None = None
    occurred_at: str | None = None
    classification_category: str | None = None
    classification_subcategory: str | None = None
    error_codes: list[str] = Field(default_factory=list)
    http_status_codes: list[str] = Field(default_factory=list)
    stable_labels: dict[str, str] = Field(default_factory=dict)
    provenance: dict[str, str] = Field(default_factory=dict)
    reported_severity: str | None = None
    assessed_severity: str | None = None
    priority: str | None = None


class CompatibilityCheck(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    passed: bool
    hard_block: bool = True
    detail: str


class SimilarityFactorScores(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    title_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    description_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    service_identity: float | None = Field(default=None, ge=0.0, le=1.0)
    resource_identity: float | None = Field(default=None, ge=0.0, le=1.0)
    classification_compatibility: float | None = Field(default=None, ge=0.0, le=1.0)
    alert_signature: float | None = Field(default=None, ge=0.0, le=1.0)
    temporal_proximity: float | None = Field(default=None, ge=0.0, le=1.0)
    available_weight: float = Field(default=0.0, ge=0.0, le=1.0)
    missing_weight: float = Field(default=1.0, ge=0.0, le=1.0)
    observed_weighted_similarity: float = Field(default=0.0, ge=0.0, le=1.0)
    available_evidence_similarity: float | None = Field(default=None, ge=0.0, le=1.0)
    min_possible_similarity: float = Field(default=0.0, ge=0.0, le=1.0)
    max_possible_similarity: float = Field(default=1.0, ge=0.0, le=1.0)


class CandidateMatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str
    decision: DeduplicationDecision
    match_method: DeduplicationMatchMethod
    similarity_score: float = Field(ge=0.0, le=1.0)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    matched_fingerprint_type: FingerprintType | None = None
    matched_fields: list[str] = Field(default_factory=list)
    differing_fields: list[str] = Field(default_factory=list)
    temporal_compatible: bool = False
    lifecycle_compatible: bool = False
    factor_scores: SimilarityFactorScores | None = None
    compatibility_checks: list[CompatibilityCheck] = Field(default_factory=list)
    explanation: str = ""


class RejectedCandidate(BaseModel):
    """Explainable diagnostic record for an evaluated but rejected candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str
    evaluation_status: str = "REJECTED"
    retrieval_method: str = "candidate_retrieval"
    match_method: DeduplicationMatchMethod = DeduplicationMatchMethod.NONE
    similarity_score: float | None = Field(default=None, ge=0.0, le=1.0)
    identity_compatible: bool = True
    environment_compatible: bool | None = None
    resource_compatible: bool | None = None
    classification_compatible: bool | None = None
    temporal_compatible: bool | None = None
    lifecycle_compatible: bool | None = None
    applied_rule_ids: list[str] = Field(default_factory=list)
    rejection_reason_codes: list[RejectionReasonCode] = Field(default_factory=list)
    explanation: str = ""
    missing_evidence: list[str] = Field(default_factory=list)
    conflicting_evidence: list[str] = Field(default_factory=list)


class CandidateSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    retrieved: int = Field(default=0, ge=0)
    evaluated: int = Field(default=0, ge=0)
    rejected: int = Field(default=0, ge=0)
    truncated: bool = False
    retrieval_strategies: list[str] = Field(default_factory=list)
    fingerprint_coverage_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    indexed_incidents: int | None = Field(default=None, ge=0)
    total_incidents: int | None = Field(default=None, ge=0)
    coverage_scope: str = "unknown"
    coverage_status: str = "UNKNOWN"


class DeduplicationResult(BaseModel):
    """Complete, versioned, explainable Step 1.5.1 deduplication recommendation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = DEDUPLICATION_SCHEMA_VERSION
    policy_version: str
    fingerprint_version: str = FINGERPRINT_VERSION
    decision: DeduplicationDecision
    is_duplicate_recommended: bool = False
    source_event_status: SourceEventStatus = SourceEventStatus.UNKNOWN
    canonical_incident_id: str | None = None
    matched_incident_id: str | None = None
    match_method: DeduplicationMatchMethod = DeduplicationMatchMethod.NONE
    similarity_score: float | None = Field(default=None, ge=0.0, le=1.0)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    confidence_level: DeduplicationConfidenceLevel = DeduplicationConfidenceLevel.NONE
    confidence_basis: str = ""
    evidence_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    fingerprints: FingerprintBundle = Field(default_factory=FingerprintBundle)
    identity_details: dict[str, Any] = Field(default_factory=dict)
    factor_scores: SimilarityFactorScores | None = None
    candidate_summary: CandidateSummary = Field(default_factory=CandidateSummary)
    candidate_matches: list[CandidateMatch] = Field(default_factory=list)
    rejected_candidates: list[RejectedCandidate] = Field(default_factory=list)
    compatibility_checks: list[CompatibilityCheck] = Field(default_factory=list)
    applied_rules: list[str] = Field(default_factory=list)
    matched_evidence: list[str] = Field(default_factory=list)
    conflicting_evidence: list[str] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    severity_escalation_detected: bool = False
    priority_escalation_detected: bool = False
    requires_human_review: bool = True
    review_reasons: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=2000)
    warnings: list[str] = Field(default_factory=list)
    assessed_at: str = Field(min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
