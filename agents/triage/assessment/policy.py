"""Versioned, validated policies for Step 1.4 Severity & Priority Assessment."""

import math
from typing import Mapping

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agents.triage.assessment.enums import (
    EnvironmentLevel,
    ImpactLevel,
    PriorityLevel,
    ServiceCriticalityTier,
    UrgencyLevel,
)
from agents.triage.assessment.schemas import ServiceMetadataInput

ASSESSMENT_POLICY_VERSION = "1.0.0"
_WEIGHT_TOLERANCE = 1e-6


def _check_sum_to_one(name: str, values: list[float]) -> None:
    if any(not math.isfinite(v) or v < 0.0 for v in values):
        raise ValueError(f"{name} weights must be finite non-negative numbers.")
    total = sum(values)
    if not math.isclose(total, 1.0, abs_tol=_WEIGHT_TOLERANCE):
        raise ValueError(f"{name} weights must sum to 1.0 (got {total:.6f}).")


class SeverityWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    technical_impact: float = Field(default=0.30, ge=0.0, le=1.0)
    business_impact: float = Field(default=0.25, ge=0.0, le=1.0)
    affected_scope: float = Field(default=0.20, ge=0.0, le=1.0)
    service_criticality: float = Field(default=0.15, ge=0.0, le=1.0)
    operational_risk: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_sum(self) -> "SeverityWeights":
        _check_sum_to_one(
            "Severity",
            [
                self.technical_impact,
                self.business_impact,
                self.affected_scope,
                self.service_criticality,
                self.operational_risk,
            ],
        )
        return self


class ImpactWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    technical_impact: float = Field(default=0.40, ge=0.0, le=1.0)
    business_impact: float = Field(default=0.35, ge=0.0, le=1.0)
    affected_scope: float = Field(default=0.25, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_sum(self) -> "ImpactWeights":
        _check_sum_to_one(
            "Impact",
            [self.technical_impact, self.business_impact, self.affected_scope],
        )
        return self


class UrgencyWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    time_sensitivity: float = Field(default=0.35, ge=0.0, le=1.0)
    deterioration: float = Field(default=0.25, ge=0.0, le=1.0)
    ongoing_disruption: float = Field(default=0.20, ge=0.0, le=1.0)
    workaround_availability: float = Field(default=0.10, ge=0.0, le=1.0)
    sla_pressure: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_sum(self) -> "UrgencyWeights":
        _check_sum_to_one(
            "Urgency",
            [
                self.time_sensitivity,
                self.deterioration,
                self.ongoing_disruption,
                self.workaround_availability,
                self.sla_pressure,
            ],
        )
        return self


class ConfidenceWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_coverage: float = Field(default=0.40, ge=0.0, le=1.0)
    evidence_reliability: float = Field(default=0.30, ge=0.0, le=1.0)
    evidence_consistency: float = Field(default=0.20, ge=0.0, le=1.0)
    evidence_freshness: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_sum(self) -> "ConfidenceWeights":
        _check_sum_to_one(
            "Confidence",
            [
                self.evidence_coverage,
                self.evidence_reliability,
                self.evidence_consistency,
                self.evidence_freshness,
            ],
        )
        return self


class ScoreThresholds(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    low: float = Field(default=15.0, ge=0.0, le=100.0)
    medium: float = Field(default=40.0, ge=0.0, le=100.0)
    high: float = Field(default=65.0, ge=0.0, le=100.0)
    critical: float = Field(default=85.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def _validate_order(self) -> "ScoreThresholds":
        if not (0.0 <= self.low < self.medium < self.high < self.critical <= 100.0):
            raise ValueError("Thresholds must satisfy 0 <= low < medium < high < critical <= 100.")
        return self


class ImpactUrgencyThresholds(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    medium: float = Field(default=40.0, ge=0.0, le=100.0)
    high: float = Field(default=65.0, ge=0.0, le=100.0)
    critical: float = Field(default=85.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def _validate_order(self) -> "ImpactUrgencyThresholds":
        if not (0.0 < self.medium < self.high < self.critical <= 100.0):
            raise ValueError("Thresholds must satisfy 0 < medium < high < critical <= 100.")
        return self


class SLATargetSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    response_target_minutes: int = Field(ge=1)
    resolution_target_minutes: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_order(self) -> "SLATargetSpec":
        if self.resolution_target_minutes < self.response_target_minutes:
            raise ValueError("resolution_target_minutes must be >= response_target_minutes.")
        return self


class SLAPolicy(BaseModel):
    """Internal example SLA targets (explicitly non-contractual unless marked)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: str = "internal_default_sla"
    policy_version: str = "1.0.0"
    policy_source: str = "internal_default"
    is_contractual: bool = False
    at_risk_fraction: float = Field(default=0.25, gt=0.0, lt=1.0)
    targets: dict[PriorityLevel, SLATargetSpec] = Field(
        default_factory=lambda: {
            PriorityLevel.P1: SLATargetSpec(response_target_minutes=15, resolution_target_minutes=240),
            PriorityLevel.P2: SLATargetSpec(response_target_minutes=30, resolution_target_minutes=480),
            PriorityLevel.P3: SLATargetSpec(response_target_minutes=240, resolution_target_minutes=1440),
            PriorityLevel.P4: SLATargetSpec(response_target_minutes=1440, resolution_target_minutes=4320),
            PriorityLevel.P5: SLATargetSpec(response_target_minutes=4320, resolution_target_minutes=10080),
        }
    )

    @model_validator(mode="after")
    def _validate_priorities(self) -> "SLAPolicy":
        required = {
            PriorityLevel.P1,
            PriorityLevel.P2,
            PriorityLevel.P3,
            PriorityLevel.P4,
            PriorityLevel.P5,
        }
        missing = required - set(self.targets.keys())
        if missing:
            raise ValueError(f"SLA policy missing targets for: {sorted(p.value for p in missing)}")
        return self


CRITICALITY_SCORES: dict[ServiceCriticalityTier, float | None] = {
    ServiceCriticalityTier.TIER_0: 100.0,
    ServiceCriticalityTier.TIER_1: 80.0,
    ServiceCriticalityTier.TIER_2: 50.0,
    ServiceCriticalityTier.TIER_3: 20.0,
    ServiceCriticalityTier.UNKNOWN: None,
}

DEFAULT_PRIORITY_MATRIX: dict[str, PriorityLevel] = {
    "CRITICAL:LOW": PriorityLevel.P3,
    "CRITICAL:MEDIUM": PriorityLevel.P2,
    "CRITICAL:HIGH": PriorityLevel.P1,
    "CRITICAL:CRITICAL": PriorityLevel.P1,
    "HIGH:LOW": PriorityLevel.P3,
    "HIGH:MEDIUM": PriorityLevel.P2,
    "HIGH:HIGH": PriorityLevel.P2,
    "HIGH:CRITICAL": PriorityLevel.P1,
    "MEDIUM:LOW": PriorityLevel.P4,
    "MEDIUM:MEDIUM": PriorityLevel.P3,
    "MEDIUM:HIGH": PriorityLevel.P2,
    "MEDIUM:CRITICAL": PriorityLevel.P2,
    "LOW:LOW": PriorityLevel.P5,
    "LOW:MEDIUM": PriorityLevel.P4,
    "LOW:HIGH": PriorityLevel.P3,
    "LOW:CRITICAL": PriorityLevel.P3,
}

_REQUIRED_MATRIX_KEYS: frozenset[str] = frozenset(
    f"{imp.value}:{urg.value}"
    for imp in (ImpactLevel.LOW, ImpactLevel.MEDIUM, ImpactLevel.HIGH, ImpactLevel.CRITICAL)
    for urg in (UrgencyLevel.LOW, UrgencyLevel.MEDIUM, UrgencyLevel.HIGH, UrgencyLevel.CRITICAL)
)


class AssessmentPolicy(BaseModel):
    """Complete, validated, versioned assessment policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    policy_version: str = ASSESSMENT_POLICY_VERSION
    min_confidence: float = Field(default=0.60, gt=0.0, le=1.0)
    high_confidence: float = Field(default=0.80, gt=0.0, le=1.0)
    min_evidence_coverage: float = Field(default=0.50, gt=0.0, le=1.0)
    min_impact_coverage: float = Field(default=0.40, gt=0.0, le=1.0)
    min_urgency_coverage: float = Field(default=0.35, gt=0.0, le=1.0)
    severity_weights: SeverityWeights = Field(default_factory=SeverityWeights)
    impact_weights: ImpactWeights = Field(default_factory=ImpactWeights)
    urgency_weights: UrgencyWeights = Field(default_factory=UrgencyWeights)
    confidence_weights: ConfidenceWeights = Field(default_factory=ConfidenceWeights)
    severity_thresholds: ScoreThresholds = Field(default_factory=ScoreThresholds)
    impact_thresholds: ImpactUrgencyThresholds = Field(default_factory=ImpactUrgencyThresholds)
    urgency_thresholds: ImpactUrgencyThresholds = Field(default_factory=ImpactUrgencyThresholds)
    criticality_scores: dict[ServiceCriticalityTier, float | None] = Field(
        default_factory=lambda: dict(CRITICALITY_SCORES)
    )
    priority_matrix: dict[str, PriorityLevel] = Field(
        default_factory=lambda: dict(DEFAULT_PRIORITY_MATRIX)
    )
    sla_policy: SLAPolicy = Field(default_factory=SLAPolicy)
    # Empty by default — do NOT hardcode DEMO service names as critical services.
    service_inventory: dict[str, ServiceMetadataInput] = Field(default_factory=dict)
    environment_mappings: dict[str, EnvironmentLevel] = Field(default_factory=dict)
    stale_evidence_after_hours: float = Field(default=24.0, gt=0.0, le=720.0)
    enable_critical_escalations: bool = True

    @model_validator(mode="after")
    def _validate_policy(self) -> "AssessmentPolicy":
        for name, val in (
            ("min_confidence", self.min_confidence),
            ("high_confidence", self.high_confidence),
            ("min_evidence_coverage", self.min_evidence_coverage),
            ("min_impact_coverage", self.min_impact_coverage),
            ("min_urgency_coverage", self.min_urgency_coverage),
        ):
            if not math.isfinite(val):
                raise ValueError(f"{name} must be finite.")
        if self.high_confidence < self.min_confidence:
            raise ValueError("high_confidence must be >= min_confidence.")
        missing_keys = _REQUIRED_MATRIX_KEYS - set(self.priority_matrix.keys())
        if missing_keys:
            raise ValueError(
                f"priority_matrix missing entries: {sorted(missing_keys)}"
            )
        for key in _REQUIRED_MATRIX_KEYS:
            if self.priority_matrix[key] == PriorityLevel.UNKNOWN:
                raise ValueError(
                    f"priority_matrix entry '{key}' must be a concrete priority P1–P5."
                )
        for tier in ServiceCriticalityTier:
            if tier not in self.criticality_scores:
                raise ValueError(f"criticality_scores missing tier {tier.value}.")
            sc = self.criticality_scores[tier]
            if tier == ServiceCriticalityTier.UNKNOWN and sc is not None:
                raise ValueError("criticality_scores[UNKNOWN] must be None.")
            if sc is not None and not (0.0 <= sc <= 100.0):
                raise ValueError(f"criticality_scores[{tier.value}] must be between 0 and 100.")
        return self


class AssessmentPolicyRegistry:
    """Central registry for versioned AssessmentPolicy instances."""

    def __init__(self, policies: Mapping[str, AssessmentPolicy] | None = None) -> None:
        self._policies: dict[str, AssessmentPolicy] = {}
        if policies:
            for version, pol in policies.items():
                self.register(version, pol)
        else:
            default = AssessmentPolicy()
            self.register(default.policy_version, default)

    def register(self, version: str, policy: AssessmentPolicy) -> None:
        key = version.strip()
        if not key:
            raise ValueError("Policy version must be non-empty.")
        if key in self._policies:
            raise ValueError(f"Assessment policy version '{key}' is already registered.")
        self._policies[key] = policy

    def get(self, version: str | None = None) -> AssessmentPolicy:
        if version is None:
            return self._policies[ASSESSMENT_POLICY_VERSION]
        key = version.strip()
        if key not in self._policies:
            raise ValueError(f"Unknown assessment policy version '{key}'.")
        return self._policies[key]

    def list_versions(self) -> list[str]:
        return sorted(self._policies.keys())
