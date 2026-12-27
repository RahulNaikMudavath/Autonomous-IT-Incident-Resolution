"""Deterministic explanation generator for Step 1.5 deduplication recommendations."""

from agents.triage.deduplication.enums import DeduplicationDecision, DeduplicationMatchMethod
from agents.triage.deduplication.schemas import CandidateSummary


def build_deduplication_explanation(
    *,
    decision: DeduplicationDecision,
    canonical_incident_id: str | None,
    match_method: DeduplicationMatchMethod,
    similarity_score: float | None,
    confidence: float,
    matched_fields: list[str],
    differing_fields: list[str],
    candidate_summary: CandidateSummary,
    review_reasons: list[str],
    ambiguity_detail: str = "",
) -> str:
    if decision == DeduplicationDecision.DISABLED:
        return (
            "Incident deduplication is disabled by configuration "
            "(TRIAGE_DEDUPLICATION_ENABLED=false). No fingerprints were written and no records were merged."
        )
    if decision == DeduplicationDecision.AMBIGUOUS:
        return (
            f"Ambiguous duplicate match among {candidate_summary.evaluated} evaluated candidate(s). "
            f"{ambiguity_detail} Human review is required; no incident records were merged."
        )[:2000]
    if decision == DeduplicationDecision.INSUFFICIENT_EVIDENCE:
        return (
            "Insufficient reliable identity or symptom evidence to make a duplicate determination. "
            "No incident records were merged."
        )
    if decision == DeduplicationDecision.NOT_DUPLICATE:
        trunc_note = " (candidate search was truncated)" if candidate_summary.truncated else ""
        return (
            f"No qualifying duplicate found among {candidate_summary.evaluated} evaluated candidate(s)"
            f" within the configured scope{trunc_note}. This is not proof of global uniqueness. "
            "No incident records were merged."
        )

    parts = [
        f"Decision: {decision.value} recommending canonical incident '{canonical_incident_id}' "
        f"via {match_method.value} (confidence {confidence:.2f}"
        + (f", similarity {similarity_score:.2f}" if similarity_score is not None else "")
        + ")."
    ]
    if matched_fields:
        parts.append(f"Matched fields: {', '.join(matched_fields)}.")
    if differing_fields:
        parts.append(f"Differing fields: {', '.join(differing_fields)}.")
    if review_reasons:
        parts.append("Human review recommended.")
    parts.append("No incident records were merged or modified.")
    return " ".join(parts)[:2000]
