"""Truthful, evidence-grounded explanation builder for Step 1.6 correlation."""

from agents.triage.correlation.enums import CorrelationDecision, ReviewReasonCode
from agents.triage.correlation.schemas import (
    CandidateRetrievalSummary,
    RelationshipRecommendation,
)


def build_pair_explanation(
    *,
    current_id: str,
    candidate_id: str,
    decision: CorrelationDecision,
    score: float,
    confidence: float,
    relationship_types: list[str],
    dependency_path: list[str],
    shared_components: list[str],
    temporal_diff_seconds: float | None,
    has_contradiction: bool,
) -> str:
    parts = [
        f"{current_id} and {candidate_id}: {decision.value} "
        f"(score={score:.2f}, confidence={confidence:.2f}, types={', '.join(relationship_types) or 'none'})."
    ]
    if dependency_path:
        parts.append(f"Dependency path: {' -> '.join(dependency_path)}.")
    if shared_components:
        parts.append(f"Shared component(s): {', '.join(shared_components)}.")
    if temporal_diff_seconds is not None:
        if temporal_diff_seconds > 0:
            parts.append(f"{current_id} occurred {abs(temporal_diff_seconds):.0f}s before {candidate_id}.")
        elif temporal_diff_seconds < 0:
            parts.append(f"{candidate_id} occurred {abs(temporal_diff_seconds):.0f}s before {current_id}.")
        else:
            parts.append("Incidents occurred simultaneously.")
    if has_contradiction:
        parts.append("Contradictory evidence detected; human review required.")
    parts.append("Recommendation only; correlation does not establish confirmed causation.")
    return " ".join(parts)


def build_overall_explanation(
    *,
    current_id: str,
    decision: CorrelationDecision,
    relationships: list[RelationshipRecommendation],
    candidate_summary: CandidateRetrievalSummary,
    review_reasons: list[ReviewReasonCode],
) -> str:
    if decision == CorrelationDecision.DISABLED:
        return "Incident correlation is disabled by server-side configuration (TRIAGE_CORRELATION_ENABLED=false)."
    if decision == CorrelationDecision.INSUFFICIENT_EVIDENCE:
        return (
            f"Insufficient reliable evidence to correlate {current_id} "
            f"({candidate_summary.evaluated} candidate(s) evaluated, coverage={candidate_summary.coverage_status.value})."
        )
    if decision == CorrelationDecision.NOT_CORRELATED:
        return (
            f"No qualifying correlated incidents found for {current_id} within the evaluated scope "
            f"({candidate_summary.evaluated} candidate(s) evaluated; this does not prove global independence)."
        )
    if decision == CorrelationDecision.AMBIGUOUS:
        return (
            f"Multiple competing correlation or root cause hypotheses remain plausible for {current_id}; "
            "human review is required."
        )
    corr_ids = [r.incident_id for r in relationships if r.decision == CorrelationDecision.CORRELATED]
    poss_ids = [r.incident_id for r in relationships if r.decision == CorrelationDecision.POSSIBLY_CORRELATED]
    bits = [f"Evaluated {candidate_summary.evaluated} candidate(s) for {current_id}:"]
    if corr_ids:
        bits.append(f"{len(corr_ids)} correlated ({', '.join(corr_ids[:5])}).")
    if poss_ids:
        bits.append(f"{len(poss_ids)} possibly correlated ({', '.join(poss_ids[:5])}).")
    if review_reasons:
        bits.append("Human review recommended.")
    return " ".join(bits)
