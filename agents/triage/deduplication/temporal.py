"""UTC temporal compatibility evaluator & proximity scorer."""

from datetime import datetime, timezone

from agents.triage.deduplication.enums import ACTIVE_LIFECYCLE_GROUPS, LifecycleGroup
from agents.triage.deduplication.policy import DeduplicationPolicy


def parse_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_temporal_compatibility(
    *,
    incoming_at: str | None,
    candidate_at: str | None,
    candidate_lifecycle: LifecycleGroup,
    policy: DeduplicationPolicy,
    same_verified_occurrence: bool = False,
) -> tuple[bool, float | None, str]:
    """Return (is_compatible, temporal_proximity_score_or_None, detail)."""
    t_inc = parse_utc(incoming_at)
    t_cand = parse_utc(candidate_at)
    if t_inc is None or t_cand is None:
        if same_verified_occurrence:
            return True, None, "Verified occurrence identity matched despite missing timestamp."
        return False, None, "Missing trusted occurrence timestamp for temporal compatibility."

    diff_seconds = abs((t_inc - t_cand).total_seconds())
    # Allow configured clock skew tolerance on exact/near boundaries
    effective_diff = max(0.0, diff_seconds - float(policy.clock_skew_seconds))
    diff_minutes = effective_diff / 60.0

    # Resolved/closed candidate must NOT absorb a new later firing episode
    if candidate_lifecycle in (LifecycleGroup.RESOLVED, LifecycleGroup.CLOSED):
        if same_verified_occurrence:
            return True, 1.0, "Same verified historical occurrence (does not reopen resolved incident)."
        return False, 0.0, "Candidate is resolved/closed; new occurrence must not merge into resolved episode."

    allowed_window = (
        float(policy.active_window_minutes)
        if candidate_lifecycle in ACTIVE_LIFECYCLE_GROUPS
        else float(policy.window_minutes)
    )
    if diff_minutes > allowed_window:
        return (
            False,
            0.0,
            f"Time delta {diff_minutes:.1f}m exceeds allowed window ({allowed_window:.0f}m).",
        )

    score_window = float(policy.window_minutes) if diff_minutes <= policy.window_minutes else allowed_window
    proximity = round(max(0.0, min(1.0, 1.0 - (diff_minutes / max(1.0, score_window)))), 4)
    return (
        True,
        proximity,
        f"Time delta {diff_minutes:.1f}m within {allowed_window:.0f}m window (proximity={proximity:.2f}).",
    )
