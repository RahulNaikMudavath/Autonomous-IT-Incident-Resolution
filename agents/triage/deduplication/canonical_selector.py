"""Canonical incident recommendation selector with ambiguity and cycle guards."""

from agents.triage.deduplication.enums import (
    ACTIVE_LIFECYCLE_GROUPS,
    DeduplicationDecision,
)
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.schemas import CandidateMatch, ResolvedIdentity
from agents.triage.deduplication.temporal import parse_utc


def select_canonical_candidate(
    *,
    incoming: ResolvedIdentity,
    matches: list[CandidateMatch],
    candidate_identities: dict[str, ResolvedIdentity],
    policy: DeduplicationPolicy,
) -> tuple[CandidateMatch | None, bool, str]:
    """Select the best eligible candidate or report substantive ambiguity."""
    eligible = [
        m
        for m in matches
        if m.incident_id != incoming.incident_id
        and m.decision in (
            DeduplicationDecision.EXACT_DUPLICATE,
            DeduplicationDecision.NEAR_DUPLICATE,
            DeduplicationDecision.POSSIBLE_DUPLICATE,
        )
    ]
    if not eligible:
        return None, False, "No eligible duplicate candidate found."

    def _sort_key(m: CandidateMatch) -> tuple:
        cand = candidate_identities.get(m.incident_id)
        decision_rank = {
            DeduplicationDecision.EXACT_DUPLICATE: 3,
            DeduplicationDecision.NEAR_DUPLICATE: 2,
            DeduplicationDecision.POSSIBLE_DUPLICATE: 1,
        }.get(m.decision, 0)
        is_active = 1 if (cand and cand.lifecycle_group in ACTIVE_LIFECYCLE_GROUPS) else 0
        ts = parse_utc(cand.occurred_at) if cand else None
        # Earlier timestamp preferred when scores tie
        ts_key = ts.timestamp() if ts is not None else float("inf")
        return (-decision_rank, -round(m.confidence, 4), -round(m.similarity_score, 4), -is_active, ts_key, m.incident_id)

    ranked = sorted(eligible, key=_sort_key)
    top = ranked[0]

    # Check ambiguity between top two strong candidates
    if len(ranked) >= 2:
        second = ranked[1]
        if (
            top.decision in (DeduplicationDecision.EXACT_DUPLICATE, DeduplicationDecision.NEAR_DUPLICATE)
            and second.decision in (DeduplicationDecision.EXACT_DUPLICATE, DeduplicationDecision.NEAR_DUPLICATE)
            and abs(top.similarity_score - second.similarity_score) < policy.min_margin
            and abs(top.confidence - second.confidence) < policy.min_margin
        ):
            return (
                None,
                True,
                (
                    f"Ambiguous candidates '{top.incident_id}' ({top.similarity_score:.2f}) and "
                    f"'{second.incident_id}' ({second.similarity_score:.2f}) are within "
                    f"min_margin={policy.min_margin:.2f}."
                ),
            )

    return top, False, f"Selected '{top.incident_id}' as canonical recommendation."
