"""Independent urgency analyzer (time sensitivity, deterioration, disruption, workaround, SLA pressure)."""

from datetime import datetime

from agents.triage.assessment.enums import AssessmentBasis, UrgencyLevel
from agents.triage.assessment.evidence_extractor import ExtractedAssessmentEvidence
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import UrgencyAssessment


def _urgency_level_from_score(score: float | None, policy: AssessmentPolicy) -> UrgencyLevel:
    if score is None:
        return UrgencyLevel.UNKNOWN
    t = policy.urgency_thresholds
    if score >= t.critical:
        return UrgencyLevel.CRITICAL
    if score >= t.high:
        return UrgencyLevel.HIGH
    if score >= t.medium:
        return UrgencyLevel.MEDIUM
    return UrgencyLevel.LOW


def analyze_urgency(
    bundle: ExtractedAssessmentEvidence,
    policy: AssessmentPolicy,
    *,
    basis: AssessmentBasis,
    assessed_at: datetime,
) -> UrgencyAssessment:
    """Assess urgency independently from severity and proposed priority targets."""
    w = policy.urgency_weights
    missing: list[str] = []

    # 1. Time sensitivity (35%)
    time_score: float | None = None
    if bundle.is_recovered and basis == AssessmentBasis.CURRENT_STATE:
        time_score = 10.0
    elif bundle.signals.get("immediate_time_sensitivity") or bundle.signals.get("confirmed_security_compromise") or bundle.signals.get("confirmed_major_data_loss"):
        time_score = 95.0
    elif bundle.time_to_exhaustion_hours is not None:
        h = bundle.time_to_exhaustion_hours
        time_score = 95.0 if h <= 2 else (80.0 if h <= 12 else (60.0 if h <= 48 else 35.0))
    elif bundle.cert_expiry_days is not None:
        d = bundle.cert_expiry_days
        time_score = 95.0 if d <= 1 else (80.0 if d <= 7 else (50.0 if d <= 30 else 15.0))
    elif bundle.signals.get("service_unavailable"):
        time_score = 90.0
    elif bundle.signals.get("service_degradation"):
        time_score = 65.0
    elif bundle.signals.get("informational_only"):
        time_score = 10.0
    else:
        missing.append("time_sensitivity")

    # 2. Deterioration (25%) — NEVER assumed from a single metric observation
    deterioration_score: float | None = None
    if bundle.deteriorating is True:
        deterioration_score = 85.0
    elif bundle.deteriorating is False or (bundle.is_recovered and basis == AssessmentBasis.CURRENT_STATE):
        deterioration_score = 15.0
    else:
        missing.append("deterioration_trend")

    # 3. Ongoing disruption (20%)
    disruption_score: float | None = None
    if bundle.is_recovered and basis == AssessmentBasis.CURRENT_STATE:
        disruption_score = 10.0
    elif bundle.signals.get("service_unavailable"):
        disruption_score = 95.0
    elif bundle.signals.get("service_degradation") or bundle.signals.get("error_rate_elevated"):
        disruption_score = 70.0
    elif bundle.signals.get("failed_health_probe"):
        disruption_score = 55.0
    elif bundle.signals.get("informational_only"):
        disruption_score = 5.0
    else:
        missing.append("ongoing_disruption")

    # 4. Workaround availability (10%) — NEVER assumed to exist
    workaround_score: float | None = None
    if bundle.verified_workaround_available is True:
        workaround_score = 20.0
    elif bundle.verified_workaround_available is False:
        workaround_score = 90.0
    else:
        missing.append("workaround_availability")

    # 5. SLA pressure (10%) — ONLY from independently established contractual SLA
    # (never from newly proposed priority's target, preventing circular dependency).
    sla_pressure_score: float | None = None
    if bundle.contractual_response_sla_minutes is not None and bundle.incident_opened_at is not None:
        if bundle.is_resolved or (bundle.is_recovered and basis == AssessmentBasis.CURRENT_STATE):
            sla_pressure_score = 10.0
        else:
            elapsed_min = max(0.0, (assessed_at - bundle.incident_opened_at).total_seconds() / 60.0)
            target_min = float(bundle.contractual_response_sla_minutes)
            ratio = elapsed_min / target_min
            if ratio >= 1.0:
                sla_pressure_score = 95.0
            elif ratio >= 0.75:
                sla_pressure_score = 80.0
            elif ratio >= 0.50:
                sla_pressure_score = 60.0
            else:
                sla_pressure_score = 30.0
    else:
        missing.append("contractual_sla_pressure")

    factors: list[tuple[float, float | None]] = [
        (w.time_sensitivity, time_score),
        (w.deterioration, deterioration_score),
        (w.ongoing_disruption, disruption_score),
        (w.workaround_availability, workaround_score),
        (w.sla_pressure, sla_pressure_score),
    ]
    known_weight = sum(wt for wt, val in factors if val is not None)
    if known_weight <= 0.0:
        return UrgencyAssessment(
            level=UrgencyLevel.UNKNOWN,
            score=None,
            time_sensitivity_score=time_score,
            deterioration_score=deterioration_score,
            ongoing_disruption_score=disruption_score,
            workaround_score=workaround_score,
            sla_pressure_score=sla_pressure_score,
            evidence_coverage=0.0,
            missing_fields=missing,
            explanation="Urgency is UNKNOWN because no time-sensitivity, trend, disruption, workaround, or contractual SLA evidence was available.",
        )

    weighted_sum = sum(wt * val for wt, val in factors if val is not None)
    normalized_score = round(weighted_sum / known_weight, 2)

    if known_weight < policy.min_urgency_coverage:
        return UrgencyAssessment(
            level=UrgencyLevel.UNKNOWN,
            score=normalized_score,
            time_sensitivity_score=time_score,
            deterioration_score=deterioration_score,
            ongoing_disruption_score=disruption_score,
            workaround_score=workaround_score,
            sla_pressure_score=sla_pressure_score,
            evidence_coverage=round(known_weight, 4),
            missing_fields=missing,
            explanation=(
                f"Urgency evidence coverage ({known_weight:.2f}) is below minimum threshold "
                f"({policy.min_urgency_coverage:.2f}); missing {', '.join(missing)}."
            ),
        )

    level = _urgency_level_from_score(normalized_score, policy)
    return UrgencyAssessment(
        level=level,
        score=normalized_score,
        time_sensitivity_score=time_score,
        deterioration_score=deterioration_score,
        ongoing_disruption_score=disruption_score,
        workaround_score=workaround_score,
        sla_pressure_score=sla_pressure_score,
        evidence_coverage=round(known_weight, 4),
        missing_fields=missing,
        explanation=(
            f"Urgency assessed as {level.value} (score {normalized_score:.1f}/100, "
            f"coverage {known_weight:.0%})."
            + (f" Missing: {', '.join(missing)}." if missing else "")
        ),
    )
