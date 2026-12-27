"""Validated, versioned policy & registry for Step 1.6 Incident Correlation."""

import math
from typing import Mapping

from pydantic import BaseModel, ConfigDict, Field, model_validator

CORRELATION_POLICY_VERSION = "1.1.0"
_TOL = 1e-6


def _sum_to_one(name: str, values: list[float]) -> None:
    if any(not math.isfinite(v) or v < 0.0 for v in values):
        raise ValueError(f"{name} weights must be finite non-negative numbers.")
    total = sum(values)
    if not math.isclose(total, 1.0, abs_tol=_TOL):
        raise ValueError(f"{name} weights must sum to 1.0 (got {total:.6f}).")


class CorrelationWeights(BaseModel):
    """Factor weights for weighted correlation scoring (sum = 1.0)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    temporal: float = Field(default=0.20, ge=0.0, le=1.0)
    dependency: float = Field(default=0.25, ge=0.0, le=1.0)
    topology: float = Field(default=0.20, ge=0.0, le=1.0)
    symptom: float = Field(default=0.15, ge=0.0, le=1.0)
    identity: float = Field(default=0.10, ge=0.0, le=1.0)
    change_event: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate(self) -> "CorrelationWeights":
        _sum_to_one(
            "CorrelationWeights",
            [
                self.temporal,
                self.dependency,
                self.topology,
                self.symptom,
                self.identity,
                self.change_event,
            ],
        )
        return self


class ConfidenceWeights(BaseModel):
    """Independent confidence weights (sum = 1.0)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_coverage: float = Field(default=0.25, ge=0.0, le=1.0)
    evidence_reliability: float = Field(default=0.30, ge=0.0, le=1.0)
    relationship_consistency: float = Field(default=0.20, ge=0.0, le=1.0)
    temporal_consistency: float = Field(default=0.15, ge=0.0, le=1.0)
    completeness: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate(self) -> "ConfidenceWeights":
        _sum_to_one(
            "ConfidenceWeights",
            [
                self.evidence_coverage,
                self.evidence_reliability,
                self.relationship_consistency,
                self.temporal_consistency,
                self.completeness,
            ],
        )
        return self


class RootCauseWeights(BaseModel):
    """Preliminary root cause hypothesis ranking weights (sum = 1.0)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    dependency_propagation: float = Field(default=0.30, ge=0.0, le=1.0)
    temporal_precedence: float = Field(default=0.20, ge=0.0, le=1.0)
    symptom_compatibility: float = Field(default=0.20, ge=0.0, le=1.0)
    shared_infra_or_change: float = Field(default=0.15, ge=0.0, le=1.0)
    downstream_impact: float = Field(default=0.10, ge=0.0, le=1.0)
    evidence_consistency: float = Field(default=0.05, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate(self) -> "RootCauseWeights":
        _sum_to_one(
            "RootCauseWeights",
            [
                self.dependency_propagation,
                self.temporal_precedence,
                self.symptom_compatibility,
                self.shared_infra_or_change,
                self.downstream_impact,
                self.evidence_consistency,
            ],
        )
        return self


class CorrelationPolicy(BaseModel):
    """Centralized, validated configuration for Step 1.6 correlation decisions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    policy_version: str = CORRELATION_POLICY_VERSION
    strong_window_minutes: int = Field(default=5, ge=1, le=10080)
    window_minutes: int = Field(default=30, ge=1, le=10080)
    extended_window_minutes: int = Field(default=120, ge=1, le=10080)
    active_window_minutes: int = Field(default=1440, ge=1, le=43200)
    clock_skew_seconds: int = Field(default=120, ge=0, le=3600)
    temporal_decay_minutes: float = Field(default=15.0, gt=0.0, le=10080.0)
    strong_threshold: float = Field(default=0.80, gt=0.0, le=1.0)
    possible_threshold: float = Field(default=0.60, gt=0.0, le=1.0)
    weak_threshold: float = Field(default=0.40, gt=0.0, le=1.0)
    min_evidence_coverage: float = Field(default=0.60, gt=0.0, le=1.0)
    high_confidence: float = Field(default=0.85, gt=0.0, le=1.0)
    medium_confidence: float = Field(default=0.65, gt=0.0, le=1.0)
    max_candidates: int = Field(default=200, ge=1, le=2000)
    max_graph_depth: int = Field(default=3, ge=1, le=10)
    max_visited_nodes: int = Field(default=500, ge=1, le=5000)
    max_group_size: int = Field(default=50, ge=2, le=500)
    max_group_depth: int = Field(default=3, ge=1, le=10)
    topology_stale_days: int = Field(default=30, ge=1, le=3650)
    min_dependency_reliability: float = Field(default=0.60, gt=0.0, le=1.0)
    min_topology_reliability: float = Field(default=0.60, gt=0.0, le=1.0)
    classification_cache_size: int = Field(default=2048, ge=0, le=50000)
    classification_cache_ttl_seconds: int = Field(default=300, ge=1, le=86400)
    diagnostics_enabled: bool = False
    large_group_review_threshold: int = Field(default=10, ge=2, le=500)
    root_cause_ambiguity_margin: float = Field(default=0.10, ge=0.0, le=1.0)
    weights: CorrelationWeights = Field(default_factory=CorrelationWeights)
    confidence_weights: ConfidenceWeights = Field(default_factory=ConfidenceWeights)
    root_cause_weights: RootCauseWeights = Field(default_factory=RootCauseWeights)

    @model_validator(mode="after")
    def _validate(self) -> "CorrelationPolicy":
        if not (
            self.strong_window_minutes
            <= self.window_minutes
            <= self.extended_window_minutes
            <= self.active_window_minutes
        ):
            raise ValueError(
                "Correlation windows must satisfy strong <= standard <= extended <= active."
            )
        if not (self.weak_threshold <= self.possible_threshold <= self.strong_threshold):
            raise ValueError(
                "Correlation thresholds must satisfy weak <= possible <= strong."
            )
        if self.medium_confidence > self.high_confidence:
            raise ValueError("medium_confidence must be <= high_confidence.")
        if not math.isfinite(self.temporal_decay_minutes):
            raise ValueError("temporal_decay_minutes must be finite.")
        return self


class CorrelationPolicyRegistry:
    def __init__(self, policies: Mapping[str, CorrelationPolicy] | None = None) -> None:
        self._policies: dict[str, CorrelationPolicy] = {}
        if policies:
            for ver, pol in policies.items():
                self.register(ver, pol)
        else:
            default = CorrelationPolicy()
            self.register(default.policy_version, default)

    def register(self, version: str, policy: CorrelationPolicy) -> None:
        key = version.strip()
        if not key:
            raise ValueError("Policy version must be non-empty.")
        if key in self._policies:
            raise ValueError(f"Correlation policy version '{key}' already registered.")
        self._policies[key] = policy

    def get(self, version: str | None = None) -> CorrelationPolicy:
        if version is None:
            return self._policies[CORRELATION_POLICY_VERSION]
        key = version.strip()
        if key not in self._policies:
            raise ValueError(f"Unknown correlation policy version '{key}'.")
        return self._policies[key]
