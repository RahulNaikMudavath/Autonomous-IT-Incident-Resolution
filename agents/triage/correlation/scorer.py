"""Missing-evidence-aware weighted correlation scorer with strict coverage (Step 1.6.1)."""

from dataclasses import dataclass

from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import FactorScores, ScoreBreakdown
from agents.triage.deduplication.enums import IdentityVerificationStatus


_RELIABILITY_FACTOR: dict[IdentityVerificationStatus, float] = {
    IdentityVerificationStatus.VERIFIED: 1.0,
    IdentityVerificationStatus.REPORTED: 0.70,
    IdentityVerificationStatus.INFERRED: 0.40,
    IdentityVerificationStatus.UNKNOWN: 0.0,
}


@dataclass(frozen=True)
class ScoringResult:
    score: float
    breakdown: ScoreBreakdown
    has_reliable_anchor: bool


def compute_weighted_score(
    *,
    factor_scores: FactorScores,
    factor_verification: dict[str, IdentityVerificationStatus],
    factor_reliability: dict[str, float] | None = None,
    policy: CorrelationPolicy,
    has_dependency_anchor: bool,
    has_topology_anchor: bool,
    has_change_anchor: bool,
    has_resource_symptom_anchor: bool,
) -> ScoringResult:
    """Compute weighted correlation score separating available, strict-verified, and reliability-adjusted coverage."""
    weights = policy.weights
    pairs: tuple[tuple[str, float | None, float], ...] = (
        ("temporal", factor_scores.temporal, weights.temporal),
        ("dependency", factor_scores.dependency, weights.dependency),
        ("topology", factor_scores.topology, weights.topology),
        ("symptom", factor_scores.symptom, weights.symptom),
        ("identity", factor_scores.identity, weights.identity),
        ("change_event", factor_scores.change_event, weights.change_event),
    )

    observed_contrib = 0.0
    available_weight = 0.0
    missing_weight = 0.0
    strict_verified_weight = 0.0
    reliability_adjusted_weight = 0.0

    for name, value, weight in pairs:
        if value is None:
            missing_weight += weight
            continue
        available_weight += weight
        observed_contrib += value * weight
        ver = factor_verification.get(name, IdentityVerificationStatus.UNKNOWN)
        # Strictly VERIFIED evidence only! Reported/inferred NEVER inflate verified coverage.
        if ver == IdentityVerificationStatus.VERIFIED:
            strict_verified_weight += weight
        if factor_reliability is not None and name in factor_reliability:
            eff = max(0.0, min(1.0, float(factor_reliability[name])))
        else:
            eff = _RELIABILITY_FACTOR.get(ver, 0.0)
        reliability_adjusted_weight += weight * eff

    observed_contrib = round(min(1.0, max(0.0, observed_contrib)), 4)
    available_weight = round(min(1.0, max(0.0, available_weight)), 4)
    missing_weight = round(min(1.0, max(0.0, missing_weight)), 4)
    strict_verified_cov = round(min(1.0, max(0.0, strict_verified_weight)), 4)
    reliability_adj_cov = round(min(1.0, max(0.0, reliability_adjusted_weight)), 4)

    normalized = round(observed_contrib / available_weight, 4) if available_weight > 0.0 else 0.0
    min_plausible = observed_contrib
    max_plausible = round(min(1.0, observed_contrib + missing_weight), 4)

    has_reliable_anchor = any(
        (
            has_dependency_anchor,
            has_topology_anchor,
            has_change_anchor,
            has_resource_symptom_anchor,
        )
    )
    if available_weight >= policy.min_evidence_coverage and has_reliable_anchor:
        final_score = normalized
    elif available_weight >= policy.min_evidence_coverage:
        # Without a reliable anchor, cap normalized score below strong_threshold
        final_score = round(min(policy.strong_threshold - 0.01, normalized), 4)
    else:
        final_score = observed_contrib

    return ScoringResult(
        score=round(min(1.0, max(0.0, final_score)), 4),
        breakdown=ScoreBreakdown(
            observed_weighted_contribution=observed_contrib,
            available_weight=available_weight,
            missing_weight=missing_weight,
            normalized_score=normalized,
            min_plausible_score=min_plausible,
            max_plausible_score=max_plausible,
            evidence_coverage=available_weight,
            verified_evidence_coverage=strict_verified_cov,
            strict_verified_coverage=strict_verified_cov,
            reliability_adjusted_coverage=reliability_adj_cov,
        ),
        has_reliable_anchor=has_reliable_anchor,
    )
