"""Independent evidence-dependent correlation confidence scorer (Step 1.6.1)."""

from agents.triage.correlation.enums import (
    CorrelationConfidenceLevel,
    CorrelationDecision,
)
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import ConfidenceBreakdown


def confidence_level_for(score: float, policy: CorrelationPolicy) -> CorrelationConfidenceLevel:
    if score <= 0.0:
        return CorrelationConfidenceLevel.NONE
    if score >= policy.high_confidence:
        return CorrelationConfidenceLevel.HIGH
    if score >= policy.medium_confidence:
        return CorrelationConfidenceLevel.MEDIUM
    return CorrelationConfidenceLevel.LOW


def compute_correlation_confidence(
    *,
    decision: CorrelationDecision,
    evidence_coverage: float,
    evidence_reliability: float,
    relationship_consistency: float,
    temporal_consistency: float,
    retrieval_completeness: float,
    topology_stale: bool = False,
    topology_freshness_unknown: bool = False,
    has_inferred_identity: bool = False,
    has_contradiction: bool = False,
    decisive_incompatibility: bool = False,
    policy: CorrelationPolicy,
) -> tuple[float, CorrelationConfidenceLevel, ConfidenceBreakdown]:
    """Compute an independent, deterministic, bounded [0, 1] confidence score + breakdown.

    Engineering assessment of evidence support/absence — NOT a calibrated probability.
    """
    cov = round(max(0.0, min(1.0, evidence_coverage)), 4)
    rel = round(max(0.0, min(1.0, evidence_reliability)), 4)
    rc = round(max(0.0, min(1.0, relationship_consistency)), 4)
    tc = round(max(0.0, min(1.0, temporal_consistency)), 4)
    comp = round(max(0.0, min(1.0, retrieval_completeness)), 4)

    if decision == CorrelationDecision.DISABLED:
        return (
            0.0,
            CorrelationConfidenceLevel.NONE,
            ConfidenceBreakdown(
                evidence_coverage=0.0,
                evidence_reliability=0.0,
                relationship_consistency=0.0,
                temporal_consistency=0.0,
                completeness=0.0,
                raw_score=0.0,
                final_score=0.0,
                penalties_applied=["disabled"],
                basis="DISABLED",
                explanation="Correlation is disabled by configuration.",
            ),
        )
    if decision == CorrelationDecision.INSUFFICIENT_EVIDENCE:
        return (
            0.0,
            CorrelationConfidenceLevel.NONE,
            ConfidenceBreakdown(
                evidence_coverage=cov,
                evidence_reliability=rel,
                relationship_consistency=rc,
                temporal_consistency=tc,
                completeness=comp,
                raw_score=0.0,
                final_score=0.0,
                penalties_applied=["insufficient_evidence"],
                basis="INSUFFICIENT",
                explanation="Insufficient reliable evidence to assign a defensible correlation confidence.",
            ),
        )

    w = policy.confidence_weights
    penalties: list[str] = []

    raw = (
        w.evidence_coverage * cov
        + w.evidence_reliability * rel
        + w.relationship_consistency * rc
        + w.temporal_consistency * tc
        + w.completeness * comp
    )
    raw = round(max(0.0, min(1.0, raw)), 4)
    adj = raw

    if has_inferred_identity:
        adj *= 0.85
        penalties.append("inferred_identity(x0.85)")
    if topology_stale:
        adj *= 0.85
        penalties.append("stale_topology(x0.85)")
    elif topology_freshness_unknown:
        adj *= 0.92
        penalties.append("unknown_topology_freshness(x0.92)")
    if has_contradiction:
        adj *= 0.75
        penalties.append("contradictory_evidence(x0.75)")

    if decision == CorrelationDecision.AMBIGUOUS:
        cap = policy.medium_confidence - 0.05
        if adj > cap:
            adj = cap
            penalties.append(f"ambiguous_cap({cap:.2f})")
        basis = "AMBIGUITY"
        explanation = f"Ambiguous correlation hypotheses cap confidence at {adj:.2f} (raw={raw:.2f})."
    elif decision == CorrelationDecision.POSSIBLY_CORRELATED:
        cap = policy.high_confidence - 0.05
        if adj > cap:
            adj = cap
            penalties.append(f"possible_cap({cap:.2f})")
        basis = "POSITIVE_SUPPORT"
        explanation = f"Partial supporting evidence yields confidence {adj:.2f} (raw={raw:.2f})."
    elif decision == CorrelationDecision.NOT_CORRELATED:
        # Negative confidence reflects strength of negative evidence / completeness within scope.
        if decisive_incompatibility:
            cap = 0.90 if comp >= 0.85 else 0.75
            basis = "NEGATIVE_ABSENCE"
            explanation = (
                f"Decisive verified incompatibility supports NOT_CORRELATED within evaluated scope "
                f"(confidence={min(adj, cap):.2f}, completeness={comp:.2f})."
            )
        else:
            cap = 0.90 if comp >= 0.90 else (0.70 if comp >= 0.60 else 0.55)
            basis = "NEGATIVE_ABSENCE"
            explanation = (
                f"Negative absence confidence within evaluated scope is {min(adj, cap):.2f} "
                f"(raw={raw:.2f}, completeness={comp:.2f})."
            )
        if adj > cap:
            adj = cap
            penalties.append(f"negative_completeness_cap({cap:.2f})")
    else:
        basis = "POSITIVE_SUPPORT"
        explanation = f"Positive supporting evidence yields confidence {adj:.2f} (raw={raw:.2f})."

    final = round(max(0.0, min(1.0, adj)), 4)
    return (
        final,
        confidence_level_for(final, policy),
        ConfidenceBreakdown(
            evidence_coverage=cov,
            evidence_reliability=rel,
            relationship_consistency=rc,
            temporal_consistency=tc,
            completeness=comp,
            raw_score=raw,
            final_score=final,
            penalties_applied=penalties,
            basis=basis,
            explanation=explanation,
        ),
    )
