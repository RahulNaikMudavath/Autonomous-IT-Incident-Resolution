"""Optional trusted change-event correlation analyzer (Step 1.6)."""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol, Sequence

from agents.triage.correlation.schemas import ChangeEvent
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.temporal import parse_utc


class ChangeEventProvider(Protocol):
    """Extension interface for plugging in a real deployment/change repository."""

    def list_changes(self, *, scope_id: str, environment: str | None = None) -> Sequence[ChangeEvent]:
        ...


class EmptyChangeEventProvider:
    """Default safe provider when no change management repository exists."""

    def list_changes(self, *, scope_id: str, environment: str | None = None) -> Sequence[ChangeEvent]:
        del scope_id, environment
        return ()


@dataclass(frozen=True)
class ChangeCorrelationAnalysis:
    score: float | None
    common_change_event_ids: tuple[str, ...]
    verification_status: IdentityVerificationStatus
    reliability: float
    is_strong_anchor: bool
    explanation: str


class ChangeEventCorrelationAnalyzer:
    """Matches incidents sharing verified change events within a relevant post-change window."""

    def __init__(self, events: Sequence[ChangeEvent] = (), *, post_change_window_minutes: int = 120) -> None:
        self._events = tuple(events)
        self._window_sec = max(60.0, float(post_change_window_minutes) * 60.0)

    @property
    def is_empty(self) -> bool:
        return not self._events

    def analyze(
        self,
        *,
        current_entities: set[str],
        current_occurred_at: datetime | None,
        candidate_entities: set[str],
        candidate_occurred_at: datetime | None,
        scope_id: str,
    ) -> ChangeCorrelationAnalysis:
        if self.is_empty:
            return ChangeCorrelationAnalysis(
                score=None,
                common_change_event_ids=(),
                verification_status=IdentityVerificationStatus.UNKNOWN,
                reliability=0.0,
                is_strong_anchor=False,
                explanation="Change event data is unavailable (no change management source configured).",
            )
        if current_occurred_at is None or candidate_occurred_at is None:
            return ChangeCorrelationAnalysis(
                score=None,
                common_change_event_ids=(),
                verification_status=IdentityVerificationStatus.UNKNOWN,
                reliability=0.0,
                is_strong_anchor=False,
                explanation="Missing incident occurrence timestamp for change event correlation.",
            )

        t_curr = current_occurred_at.astimezone(timezone.utc)
        t_cand = candidate_occurred_at.astimezone(timezone.utc)

        matched_ids: list[str] = []
        best_score = 0.0
        best_rel = 0.0
        best_ver = IdentityVerificationStatus.UNKNOWN

        for event in self._events:
            if event.scope_id != scope_id:
                continue
            ev_time = parse_utc(event.occurred_at)
            if ev_time is None:
                continue
            delta_curr = (t_curr - ev_time).total_seconds()
            delta_cand = (t_cand - ev_time).total_seconds()
            # Both incidents must occur AFTER the change event (within post-change window)
            if not (0.0 <= delta_curr <= self._window_sec and 0.0 <= delta_cand <= self._window_sec):
                continue

            target = event.affected_resource_id.strip().lower()
            both_affected = (target in current_entities and target in candidate_entities) or (
                target == "*" and bool(current_entities & candidate_entities)
            )
            if not both_affected:
                continue

            matched_ids.append(event.change_event_id)
            recency = max(0.0, 1.0 - (max(delta_curr, delta_cand) / self._window_sec))
            ver_mult = 1.0 if event.verification_status == IdentityVerificationStatus.VERIFIED else 0.70
            cand_score = round(min(1.0, (0.65 + 0.35 * recency) * event.reliability * ver_mult), 4)
            if cand_score >= best_score:
                best_score = cand_score
                best_rel = round(event.reliability * ver_mult, 4)
                best_ver = event.verification_status

        if not matched_ids:
            return ChangeCorrelationAnalysis(
                score=0.0,
                common_change_event_ids=(),
                verification_status=IdentityVerificationStatus.UNKNOWN,
                reliability=0.0,
                is_strong_anchor=False,
                explanation="No shared verified change event preceded both incidents within the window.",
            )

        matched_ids = sorted(set(matched_ids))
        return ChangeCorrelationAnalysis(
            score=best_score,
            common_change_event_ids=tuple(matched_ids),
            verification_status=best_ver,
            reliability=best_rel,
            is_strong_anchor=(best_ver == IdentityVerificationStatus.VERIFIED),
            explanation=(
                f"Both incidents followed common change event(s) {', '.join(matched_ids)} "
                "(potential contributing factor, not proven root cause)."
            ),
        )
