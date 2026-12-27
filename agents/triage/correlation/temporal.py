"""Deterministic UTC temporal correlation analyzer (Step 1.6)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import math

from agents.triage.correlation.policy import CorrelationPolicy


@dataclass(frozen=True)
class TemporalAnalysis:
    score: float | None
    difference_seconds: float | None  # candidate - current (>0 means current preceded candidate)
    abs_difference_seconds: float | None
    window_tier: str  # STRONG | STANDARD | EXTENDED | ACTIVE | OUTSIDE | UNKNOWN
    overlapping: bool
    precedence: str  # CURRENT_BEFORE_CANDIDATE | CANDIDATE_BEFORE_CURRENT | SIMULTANEOUS | UNKNOWN
    temporal_consistency: float
    explanation: str


class TemporalCorrelationAnalyzer:
    """Computes exp(-abs_diff / decay) similarity using trusted occurrence timestamps."""

    def analyze(
        self,
        *,
        current_occurred_at: datetime | None,
        candidate_occurred_at: datetime | None,
        policy: CorrelationPolicy,
        current_resolved_at: datetime | None = None,
        candidate_resolved_at: datetime | None = None,
        has_dependency_or_topology: bool = False,
        clock_now: datetime | None = None,
    ) -> TemporalAnalysis:
        if current_occurred_at is None or candidate_occurred_at is None:
            return TemporalAnalysis(
                score=None,
                difference_seconds=None,
                abs_difference_seconds=None,
                window_tier="UNKNOWN",
                overlapping=False,
                precedence="UNKNOWN",
                temporal_consistency=0.4,
                explanation="Missing trusted occurrence timestamp for temporal correlation.",
            )

        t_curr = current_occurred_at.astimezone(timezone.utc)
        t_cand = candidate_occurred_at.astimezone(timezone.utc)
        now = (clock_now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        skew = float(policy.clock_skew_seconds)

        # Reject future occurrence timestamps beyond permitted clock skew
        if (t_curr - now).total_seconds() > skew or (t_cand - now).total_seconds() > skew:
            return TemporalAnalysis(
                score=None,
                difference_seconds=None,
                abs_difference_seconds=None,
                window_tier="FUTURE_INVALID",
                overlapping=False,
                precedence="UNKNOWN",
                temporal_consistency=0.2,
                explanation="Occurrence timestamp lies in the future beyond permitted clock skew; excluded as valid temporal evidence.",
            )

        signed_diff = (t_cand - t_curr).total_seconds()
        abs_diff = abs(signed_diff)
        effective_diff_sec = max(0.0, abs_diff - skew)
        effective_diff_min = effective_diff_sec / 60.0

        # Determine precedence with clock-skew awareness
        if abs_diff <= skew:
            precedence = "SIMULTANEOUS"
        elif signed_diff > 0:
            precedence = "CURRENT_BEFORE_CANDIDATE"
        else:
            precedence = "CANDIDATE_BEFORE_CURRENT"

        # Check overlapping active/historical intervals
        curr_end = current_resolved_at.astimezone(timezone.utc) if current_resolved_at else now
        cand_end = candidate_resolved_at.astimezone(timezone.utc) if candidate_resolved_at else now
        overlapping = (t_curr <= cand_end) and (t_cand <= curr_end)

        # Window tier classification
        if effective_diff_min <= policy.strong_window_minutes:
            window_tier = "STRONG"
        elif effective_diff_min <= policy.window_minutes:
            window_tier = "STANDARD"
        elif effective_diff_min <= policy.extended_window_minutes:
            window_tier = "EXTENDED"
        elif overlapping and effective_diff_min <= policy.active_window_minutes:
            window_tier = "ACTIVE"
        else:
            window_tier = "OUTSIDE"

        # Exponential decay score
        decay_seconds = max(1.0, float(policy.temporal_decay_minutes) * 60.0)
        score = math.exp(-effective_diff_sec / decay_seconds)
        if overlapping and window_tier == "ACTIVE" and has_dependency_or_topology:
            score = max(score, 0.35)
        elif window_tier == "EXTENDED" and has_dependency_or_topology:
            score = max(score, 0.25)
        elif window_tier == "OUTSIDE":
            score = 0.0
        score = round(min(1.0, max(0.0, score)), 4)

        consistency = 0.95 if window_tier in ("STRONG", "STANDARD") else (
            0.80 if window_tier == "EXTENDED" else (0.70 if overlapping else 0.50)
        )
        if abs_diff <= skew and abs_diff > 0:
            explanation = (
                f"Incidents occurred within clock-skew tolerance ({abs_diff:.0f}s <= {skew:.0f}s); "
                f"treated as simultaneous (temporal score {score:.2f})."
            )
        else:
            explanation = (
                f"Absolute occurrence delta {abs_diff:.0f}s ({effective_diff_min:.1f}m effective, "
                f"tier={window_tier}, overlapping={overlapping}, score={score:.2f})."
            )

        return TemporalAnalysis(
            score=score,
            difference_seconds=round(signed_diff, 3),
            abs_difference_seconds=round(abs_diff, 3),
            window_tier=window_tier,
            overlapping=overlapping,
            precedence=precedence,
            temporal_consistency=consistency,
            explanation=explanation,
        )
