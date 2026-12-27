"""Validated, versioned policy & registry for Step 1.5 Incident Deduplication."""

import math
from typing import Mapping

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agents.triage.deduplication.schemas import FINGERPRINT_VERSION

DEDUPLICATION_POLICY_VERSION = "1.0.0"
_TOL = 1e-6


def _sum_to_one(name: str, values: list[float]) -> None:
    if any(not math.isfinite(v) or v < 0.0 for v in values):
        raise ValueError(f"{name} weights must be finite non-negative numbers.")
    total = sum(values)
    if not math.isclose(total, 1.0, abs_tol=_TOL):
        raise ValueError(f"{name} weights must sum to 1.0 (got {total:.6f}).")


class SimilarityWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    title_similarity: float = Field(default=0.25, ge=0.0, le=1.0)
    description_similarity: float = Field(default=0.15, ge=0.0, le=1.0)
    service_identity: float = Field(default=0.15, ge=0.0, le=1.0)
    resource_identity: float = Field(default=0.15, ge=0.0, le=1.0)
    classification_compatibility: float = Field(default=0.10, ge=0.0, le=1.0)
    alert_signature: float = Field(default=0.10, ge=0.0, le=1.0)
    temporal_proximity: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate(self) -> "SimilarityWeights":
        _sum_to_one(
            "Similarity",
            [
                self.title_similarity,
                self.description_similarity,
                self.service_identity,
                self.resource_identity,
                self.classification_compatibility,
                self.alert_signature,
                self.temporal_proximity,
            ],
        )
        return self


class DeduplicationConfidenceWeights(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    identity_reliability: float = Field(default=0.30, ge=0.0, le=1.0)
    evidence_coverage: float = Field(default=0.25, ge=0.0, le=1.0)
    evidence_consistency: float = Field(default=0.20, ge=0.0, le=1.0)
    match_uniqueness: float = Field(default=0.15, ge=0.0, le=1.0)
    temporal_reliability: float = Field(default=0.10, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate(self) -> "DeduplicationConfidenceWeights":
        _sum_to_one(
            "DeduplicationConfidence",
            [
                self.identity_reliability,
                self.evidence_coverage,
                self.evidence_consistency,
                self.match_uniqueness,
                self.temporal_reliability,
            ],
        )
        return self


class DeduplicationPolicy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    policy_version: str = DEDUPLICATION_POLICY_VERSION
    fingerprint_version: str = FINGERPRINT_VERSION
    window_minutes: int = Field(default=30, ge=1, le=10080)
    active_window_minutes: int = Field(default=1440, ge=1, le=43200)
    clock_skew_seconds: int = Field(default=120, ge=0, le=3600)
    near_threshold: float = Field(default=0.90, gt=0.0, le=1.0)
    possible_threshold: float = Field(default=0.75, gt=0.0, le=1.0)
    min_margin: float = Field(default=0.05, ge=0.0, le=1.0)
    min_evidence_coverage: float = Field(default=0.70, gt=0.0, le=1.0)
    high_confidence: float = Field(default=0.85, gt=0.0, le=1.0)
    medium_confidence: float = Field(default=0.65, gt=0.0, le=1.0)
    max_candidates: int = Field(default=100, ge=1, le=1000)
    jaccard_weight: float = Field(default=0.60, ge=0.0, le=1.0)
    cosine_weight: float = Field(default=0.40, ge=0.0, le=1.0)
    persist_fingerprints: bool = True
    similarity_weights: SimilarityWeights = Field(default_factory=SimilarityWeights)
    confidence_weights: DeduplicationConfidenceWeights = Field(
        default_factory=DeduplicationConfidenceWeights
    )
    # Sources whose source_event_id is guaranteed immutable & unique within integration namespace.
    immutable_event_id_sources: tuple[str, ...] = ("alertmanager", "webhook")

    @model_validator(mode="after")
    def _validate(self) -> "DeduplicationPolicy":
        for name, val in (
            ("near_threshold", self.near_threshold),
            ("possible_threshold", self.possible_threshold),
            ("min_margin", self.min_margin),
            ("min_evidence_coverage", self.min_evidence_coverage),
            ("high_confidence", self.high_confidence),
            ("medium_confidence", self.medium_confidence),
            ("jaccard_weight", self.jaccard_weight),
            ("cosine_weight", self.cosine_weight),
        ):
            if not math.isfinite(val):
                raise ValueError(f"{name} must be finite.")
        if self.possible_threshold > self.near_threshold:
            raise ValueError("possible_threshold must be <= near_threshold.")
        if self.medium_confidence > self.high_confidence:
            raise ValueError("medium_confidence must be <= high_confidence.")
        if self.active_window_minutes < self.window_minutes:
            raise ValueError("active_window_minutes must be >= window_minutes.")
        _sum_to_one("TextSimilarity", [self.jaccard_weight, self.cosine_weight])
        return self


class DeduplicationPolicyRegistry:
    def __init__(self, policies: Mapping[str, DeduplicationPolicy] | None = None) -> None:
        self._policies: dict[str, DeduplicationPolicy] = {}
        if policies:
            for ver, pol in policies.items():
                self.register(ver, pol)
        else:
            default = DeduplicationPolicy()
            self.register(default.policy_version, default)

    def register(self, version: str, policy: DeduplicationPolicy) -> None:
        key = version.strip()
        if not key:
            raise ValueError("Policy version must be non-empty.")
        if key in self._policies:
            raise ValueError(f"Deduplication policy version '{key}' already registered.")
        self._policies[key] = policy

    def get(self, version: str | None = None) -> DeduplicationPolicy:
        if version is None:
            return self._policies[DEDUPLICATION_POLICY_VERSION]
        key = version.strip()
        if key not in self._policies:
            raise ValueError(f"Unknown deduplication policy version '{key}'.")
        return self._policies[key]

    def list_versions(self) -> list[str]:
        return sorted(self._policies.keys())
