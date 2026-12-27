"""Versioned Pydantic schemas for Step 1.4 Severity & Priority Assessment."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from agents.triage.assessment.enums import (
    AssessmentBasis,
    AssessmentConfidenceLevel,
    AssessmentSeverity,
    AssessmentStatus,
    EnvironmentLevel,
    EvidenceTrustLevel,
    EvidenceType,
    ImpactLevel,
    PriorityLevel,
    ScopeLevel,
    ServiceCriticalityTier,
    SLAStatus,
    UrgencyLevel,
)

ASSESSMENT_SCHEMA_VERSION = "1.0"


class AssessmentEvidenceItem(BaseModel):
    """Sanitized, traceable evidence record used in severity/priority assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: str = Field(min_length=1, max_length=64)
    source_field: str = Field(min_length=1, max_length=120)
    observed_value: str = Field(min_length=1, max_length=300)
    evidence_type: EvidenceType
    trust_level: EvidenceTrustLevel
    observed_at: str | None = None
    factor: str = Field(min_length=1, max_length=64)
    contribution_score: float = Field(ge=0.0, le=100.0)
    rule_id: str = Field(min_length=1, max_length=120)
    explanation: str = Field(min_length=1, max_length=400)


class AppliedAssessmentRule(BaseModel):
    """Audit record for any explicit escalation or override policy rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1, max_length=120)
    policy_version: str = Field(min_length=1, max_length=32)
    rule_type: Literal["severity_escalation", "priority_escalation", "safety_guard"]
    triggering_evidence_ids: list[str] = Field(default_factory=list)
    previous_value: str
    resulting_value: str
    explanation: str = Field(min_length=1, max_length=500)


class ContradictionDetail(BaseModel):
    """Explicitly recorded conflict between evidence sources."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    factor: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=400)
    evidence_ids: list[str] = Field(default_factory=list)


class EnvironmentResolution(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    value: EnvironmentLevel = EnvironmentLevel.UNKNOWN
    verified: bool = False
    source: str = "unavailable"
    confidence_penalty: float = Field(default=0.0, ge=0.0, le=0.5)
    notes: str | None = None


class ServiceCriticalityResolution(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tier: ServiceCriticalityTier = ServiceCriticalityTier.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    verified: bool = False
    source: str = "unavailable"


class AffectedScopeAssessment(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    level: ScopeLevel = ScopeLevel.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    source_basis: Literal["measured", "reported", "unknown"] = "unknown"
    affected_users: int | None = Field(default=None, ge=0)
    affected_hosts: int | None = Field(default=None, ge=0)
    affected_pods: int | None = Field(default=None, ge=0)
    affected_services: int | None = Field(default=None, ge=0)
    affected_regions: int | None = Field(default=None, ge=0)
    affected_environments: int | None = Field(default=None, ge=0)
    affected_tenants: int | None = Field(default=None, ge=0)
    explanation: str = Field(min_length=1, max_length=500)


class BusinessImpactDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    level: ImpactLevel = ImpactLevel.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    missing_fields: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=500)


class TechnicalImpactDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    level: ImpactLevel = ImpactLevel.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    explanation: str = Field(min_length=1, max_length=500)


class OperationalRiskDetail(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    score: float | None = Field(default=None, ge=0.0, le=100.0)
    explanation: str = Field(min_length=1, max_length=500)


class ImpactAssessment(BaseModel):
    """Combined impact level (independent from urgency) for priority calculation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    level: ImpactLevel = ImpactLevel.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    technical_impact_score: float | None = Field(default=None, ge=0.0, le=100.0)
    business_impact_score: float | None = Field(default=None, ge=0.0, le=100.0)
    affected_scope_score: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    missing_fields: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=600)


class UrgencyAssessment(BaseModel):
    """Independent urgency assessment (separate from technical severity)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    level: UrgencyLevel = UrgencyLevel.UNKNOWN
    score: float | None = Field(default=None, ge=0.0, le=100.0)
    time_sensitivity_score: float | None = Field(default=None, ge=0.0, le=100.0)
    deterioration_score: float | None = Field(default=None, ge=0.0, le=100.0)
    ongoing_disruption_score: float | None = Field(default=None, ge=0.0, le=100.0)
    workaround_score: float | None = Field(default=None, ge=0.0, le=100.0)
    sla_pressure_score: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_coverage: float = Field(default=0.0, ge=0.0, le=1.0)
    missing_fields: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=600)


class SLATargetEvaluation(BaseModel):
    """Independent response and resolution SLA projection/evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: str = "internal_default_sla"
    policy_version: str = "1.0.0"
    policy_source: str = "internal_default"
    is_contractual: bool = False
    applicable_priority: PriorityLevel = PriorityLevel.UNKNOWN
    response_target_minutes: int | None = Field(default=None, ge=1)
    resolution_target_minutes: int | None = Field(default=None, ge=1)
    incident_opened_at: str | None = None
    assessed_at: str
    response_deadline: str | None = None
    resolution_deadline: str | None = None
    acknowledged_at: str | None = None
    resolved_at: str | None = None
    remaining_response_minutes: float | None = None
    remaining_resolution_minutes: float | None = None
    response_status: SLAStatus = SLAStatus.UNKNOWN
    resolution_status: SLAStatus = SLAStatus.UNKNOWN
    warnings: list[str] = Field(default_factory=list)


class FactorScores(BaseModel):
    """Detailed severity scoring breakdown with explicit missing-evidence bounds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    technical_impact: float | None = Field(default=None, ge=0.0, le=100.0)
    business_impact: float | None = Field(default=None, ge=0.0, le=100.0)
    affected_scope: float | None = Field(default=None, ge=0.0, le=100.0)
    service_criticality: float | None = Field(default=None, ge=0.0, le=100.0)
    operational_risk: float | None = Field(default=None, ge=0.0, le=100.0)
    known_weight: float = Field(ge=0.0, le=1.0)
    missing_weight: float = Field(ge=0.0, le=1.0)
    observed_weighted_contribution: float = Field(ge=0.0, le=100.0)
    available_evidence_score: float | None = Field(default=None, ge=0.0, le=100.0)
    min_possible_score: float = Field(ge=0.0, le=100.0)
    max_possible_score: float = Field(ge=0.0, le=100.0)


class SeverityPriorityAssessment(BaseModel):
    """Complete, versioned, explainable Step 1.4 assessment output contract."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = ASSESSMENT_SCHEMA_VERSION
    policy_version: str
    assessment_status: AssessmentStatus
    assessment_basis: AssessmentBasis
    reported_severity: str | None = None
    assessed_severity: AssessmentSeverity
    suggested_severity: AssessmentSeverity
    effective_severity: str | None = None
    severity_score: float | None = Field(default=None, ge=0.0, le=100.0)
    severity_confidence: float = Field(ge=0.0, le=1.0)
    severity_confidence_level: AssessmentConfidenceLevel
    impact: ImpactAssessment
    urgency: UrgencyAssessment
    priority: PriorityLevel
    suggested_priority: PriorityLevel
    priority_confidence: float = Field(ge=0.0, le=1.0)
    priority_confidence_level: AssessmentConfidenceLevel
    environment: EnvironmentResolution
    service_criticality: ServiceCriticalityResolution
    affected_scope: AffectedScopeAssessment
    technical_impact: TechnicalImpactDetail
    business_impact: BusinessImpactDetail
    operational_risk: OperationalRiskDetail
    sla: SLATargetEvaluation
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    factor_scores: FactorScores
    evidence: list[AssessmentEvidenceItem] = Field(default_factory=list)
    applied_rules: list[AppliedAssessmentRule] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)
    contradictions: list[ContradictionDetail] = Field(default_factory=list)
    severity_discrepancy: bool = False
    requires_human_review: bool = True
    review_reasons: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=2000)
    warnings: list[str] = Field(default_factory=list)
    assessed_at: str = Field(min_length=1, max_length=64)


class ServiceMetadataInput(BaseModel):
    """Optional trusted service metadata provided by inventory/configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    service_name: str = Field(min_length=1, max_length=128)
    environment: EnvironmentLevel | None = None
    criticality: ServiceCriticalityTier = ServiceCriticalityTier.UNKNOWN
    customer_facing: bool | None = None
    contractual_response_sla_minutes: int | None = Field(default=None, ge=1)
    contractual_resolution_sla_minutes: int | None = Field(default=None, ge=1)
    metadata: dict[str, Any] = Field(default_factory=dict)
