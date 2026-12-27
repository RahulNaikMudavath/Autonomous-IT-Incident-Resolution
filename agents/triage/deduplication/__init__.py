"""Agent 01 — Step 1.5: Deterministic, explainable Incident Deduplication."""

from agents.triage.deduplication.engine import DeduplicationEngine
from agents.triage.deduplication.enums import (
    DeduplicationConfidenceLevel,
    DeduplicationDecision,
    DeduplicationMatchMethod,
    FingerprintType,
    LifecycleGroup,
    SourceEventStatus,
    map_lifecycle_group,
)
from agents.triage.deduplication.fingerprint import (
    fingerprint_bundle_to_rows,
    generate_fingerprints,
)
from agents.triage.deduplication.identity_resolver import resolve_identity
from agents.triage.deduplication.policy import (
    DEDUPLICATION_POLICY_VERSION,
    DeduplicationConfidenceWeights,
    DeduplicationPolicy,
    DeduplicationPolicyRegistry,
    SimilarityWeights,
)
from agents.triage.deduplication.schemas import (
    DEDUPLICATION_SCHEMA_VERSION,
    FINGERPRINT_VERSION,
    CandidateMatch,
    CandidateSummary,
    CompatibilityCheck,
    DeduplicationResult,
    FingerprintBundle,
    FingerprintRecord,
    ResolvedIdentity,
    SimilarityFactorScores,
)
from agents.triage.deduplication.text_normalizer import normalize_symptom_text
from agents.triage.deduplication.text_similarity import (
    combined_text_similarity,
    cosine_similarity,
    jaccard_similarity,
)

__all__ = [
    "DEDUPLICATION_POLICY_VERSION",
    "DEDUPLICATION_SCHEMA_VERSION",
    "FINGERPRINT_VERSION",
    "CandidateMatch",
    "CandidateSummary",
    "CompatibilityCheck",
    "DeduplicationConfidenceLevel",
    "DeduplicationConfidenceWeights",
    "DeduplicationDecision",
    "DeduplicationEngine",
    "DeduplicationMatchMethod",
    "DeduplicationPolicy",
    "DeduplicationPolicyRegistry",
    "DeduplicationResult",
    "FingerprintBundle",
    "FingerprintRecord",
    "FingerprintType",
    "LifecycleGroup",
    "ResolvedIdentity",
    "SimilarityFactorScores",
    "SimilarityWeights",
    "SourceEventStatus",
    "combined_text_similarity",
    "cosine_similarity",
    "fingerprint_bundle_to_rows",
    "generate_fingerprints",
    "jaccard_similarity",
    "map_lifecycle_group",
    "normalize_symptom_text",
    "resolve_identity",
]
