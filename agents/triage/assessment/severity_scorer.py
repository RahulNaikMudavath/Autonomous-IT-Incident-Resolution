"""Weighted severity scorer with missing-evidence bounds and critical safety escalations."""

from agents.triage.assessment.enums import (
    AssessmentSeverity,
    SEVERITY_RANK,
    ServiceCriticalityTier,
)
from agents.triage.assessment.evidence_extractor import ExtractedAssessmentEvidence
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    AffectedScopeAssessment,
    AppliedAssessmentRule,
    BusinessImpactDetail,
    FactorScores,
    OperationalRiskDetail,
    ServiceCriticalityResolution,
    TechnicalImpactDetail,
)


def _severity_from_score(
    score: float,
    policy: AssessmentPolicy,
    *,
    has_info_evidence: bool,
) -> AssessmentSeverity:
    t = policy.severity_thresholds
    if score >= t.critical:
        return AssessmentSeverity.CRITICAL
    if score >= t.high:
        return AssessmentSeverity.HIGH
    if score >= t.medium:
        return AssessmentSeverity.MEDIUM
    if score >= t.low:
        return AssessmentSeverity.LOW
    if has_info_evidence:
        return AssessmentSeverity.INFO
    # Do not silently default missing/ambiguous evidence to INFO.
    return AssessmentSeverity.LOW


def score_severity(
    *,
    technical: TechnicalImpactDetail,
    business: BusinessImpactDetail,
    scope: AffectedScopeAssessment,
    criticality: ServiceCriticalityResolution,
    risk: OperationalRiskDetail,
    bundle: ExtractedAssessmentEvidence,
    policy: AssessmentPolicy,
) -> tuple[
    AssessmentSeverity,
    float | None,
    FactorScores,
    list[AppliedAssessmentRule],
    bool,
    list[str],
]:
    """Compute severity, bounds, escalation rules, provisional flag, and missing fields."""
    w = policy.severity_weights
    items: list[tuple[str, float, float | None]] = [
        ("technical_impact", w.technical_impact, technical.score),
        ("business_impact", w.business_impact, business.score),
        ("affected_scope", w.affected_scope, scope.score),
        ("service_criticality", w.service_criticality, criticality.score),
        ("operational_risk", w.operational_risk, risk.score),
    ]

    known_weight = sum(wt for _n, wt, val in items if val is not None)
    missing_weight = max(0.0, 1.0 - known_weight)
    missing_fields = [name for name, _wt, val in items if val is None]
    observed_contribution = sum(wt * val for _n, wt, val in items if val is not None)
    available_score = (
        round(observed_contribution / known_weight, 2) if known_weight > 0.0 else None
    )
    min_possible = round(observed_contribution, 2)
    max_possible = round(min(100.0, observed_contribution + missing_weight * 100.0), 2)

    factor_scores = FactorScores(
        technical_impact=technical.score,
        business_impact=business.score,
        affected_scope=scope.score,
        service_criticality=criticality.score,
        operational_risk=risk.score,
        known_weight=round(known_weight, 4),
        missing_weight=round(missing_weight, 4),
        observed_weighted_contribution=round(observed_contribution, 2),
        available_evidence_score=available_score,
        min_possible_score=min_possible,
        max_possible_score=max_possible,
    )

    applied_rules: list[AppliedAssessmentRule] = []
    has_info_ev = bool(bundle.signals.get("informational_only"))
    is_provisional = False

    if known_weight <= 0.0 or available_score is None:
        severity = AssessmentSeverity.UNKNOWN
        final_score: float | None = None
    elif known_weight < policy.min_evidence_coverage:
        # Insufficient weighted coverage: NEVER inflate a small set of factors to CRITICAL.
        severity = AssessmentSeverity.UNKNOWN
        final_score = available_score
        is_provisional = True
    else:
        severity = _severity_from_score(
            available_score, policy, has_info_evidence=has_info_ev
        )
        final_score = available_score
        if missing_fields:
            # Check if plausible [min, max] range crosses a severity boundary.
            low_band = _severity_from_score(min_possible, policy, has_info_evidence=has_info_ev)
            high_band = _severity_from_score(max_possible, policy, has_info_evidence=has_info_ev)
            if low_band != high_band:
                is_provisional = True

    # Safety guard: partial coverage must never produce an unjustified CRITICAL solely by normalization.
    if (
        severity == AssessmentSeverity.CRITICAL
        and known_weight < 0.75
        and not (
            bundle.signals.get("confirmed_major_data_loss")
            or bundle.signals.get("confirmed_security_compromise")
            or (
                bundle.signals.get("service_unavailable")
                and criticality.tier == ServiceCriticalityTier.TIER_0
                and bundle.signals.get("widespread_scope")
            )
        )
    ):
        applied_rules.append(
            AppliedAssessmentRule(
                rule_id="GUARD_PARTIAL_CRITICAL_CAP",
                policy_version=policy.policy_version,
                rule_type="safety_guard",
                triggering_evidence_ids=[],
                previous_value=AssessmentSeverity.CRITICAL.value,
                resulting_value=AssessmentSeverity.HIGH.value,
                explanation=(
                    f"Capped normalized score to HIGH because weighted evidence coverage "
                    f"({known_weight:.2f}) is below 0.75 without a critical escalation trigger."
                ),
            )
        )
        severity = AssessmentSeverity.HIGH
        is_provisional = True

    # Explicit critical safety escalation policies (strict evidence required).
    if policy.enable_critical_escalations:
        esc_id: str | None = None
        esc_reason: str | None = None
        esc_ev: list[str] = []

        if bundle.signals.get("confirmed_major_data_loss"):
            esc_id = "ESC_MAJOR_DATA_LOSS"
            esc_reason = "Confirmed major data loss triggered CRITICAL severity escalation."
            esc_ev = [e.evidence_id for e in bundle.evidence if e.rule_id == "EV_MAJOR_DATA_LOSS"]
        elif bundle.signals.get("confirmed_security_compromise"):
            esc_id = "ESC_CRITICAL_SECURITY_COMPROMISE"
            esc_reason = "Confirmed active critical security compromise triggered CRITICAL severity escalation."
            esc_ev = [e.evidence_id for e in bundle.evidence if e.rule_id == "EV_SECURITY_COMPROMISE"]
        elif (
            bundle.signals.get("service_unavailable")
            and criticality.tier == ServiceCriticalityTier.TIER_0
            and bundle.signals.get("widespread_scope")
        ):
            esc_id = "ESC_OUTAGE_TIER0"
            esc_reason = "Confirmed widespread outage of a TIER_0 mission-critical service triggered CRITICAL escalation."
            esc_ev = [
                e.evidence_id
                for e in bundle.evidence
                if e.rule_id in ("EV_SERVICE_UNAVAILABLE", "EV_SCOPE_COUNT")
            ]

        if esc_id and esc_reason and SEVERITY_RANK[severity] < SEVERITY_RANK[AssessmentSeverity.CRITICAL]:
            applied_rules.append(
                AppliedAssessmentRule(
                    rule_id=esc_id,
                    policy_version=policy.policy_version,
                    rule_type="severity_escalation",
                    triggering_evidence_ids=esc_ev,
                    previous_value=severity.value,
                    resulting_value=AssessmentSeverity.CRITICAL.value,
                    explanation=esc_reason,
                )
            )
            severity = AssessmentSeverity.CRITICAL
            if final_score is None:
                final_score = 90.0

    return severity, final_score, factor_scores, applied_rules, is_provisional, missing_fields
