"""Independent evidence-quality confidence scoring and human review trigger logic."""

from agents.triage.assessment.enums import (
    AssessmentConfidenceLevel,
    AssessmentSeverity,
    EvidenceTrustLevel,
    PriorityLevel,
    SEVERITY_RANK,
)
from agents.triage.assessment.evidence_extractor import ExtractedAssessmentEvidence
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    AppliedAssessmentRule,
    EnvironmentResolution,
    ServiceCriticalityResolution,
)

_TRUST_SCORE: dict[EvidenceTrustLevel, float] = {
    EvidenceTrustLevel.AUTHORITATIVE: 1.0,
    EvidenceTrustLevel.HIGH: 0.90,
    EvidenceTrustLevel.MEDIUM: 0.65,
    EvidenceTrustLevel.LOW: 0.40,
    EvidenceTrustLevel.UNTRUSTED: 0.15,
}


def confidence_level_for_score(
    score: float,
    policy: AssessmentPolicy,
) -> AssessmentConfidenceLevel:
    if score <= 0.0:
        return AssessmentConfidenceLevel.NONE
    if score >= policy.high_confidence:
        return AssessmentConfidenceLevel.HIGH
    if score >= policy.min_confidence:
        return AssessmentConfidenceLevel.MEDIUM
    return AssessmentConfidenceLevel.LOW


def _compute_reliability(bundle: ExtractedAssessmentEvidence) -> float:
    substantive = [e for e in bundle.evidence if e.rule_id != "EV_REPORTED_SEVERITY"]
    if not substantive:
        return 0.0
    return sum(_TRUST_SCORE[e.trust_level] for e in substantive) / len(substantive)


def compute_assessment_confidence(
    *,
    severity_coverage: float,
    priority_coverage: float,
    bundle: ExtractedAssessmentEvidence,
    environment: EnvironmentResolution,
    criticality: ServiceCriticalityResolution,
    assessed_severity: AssessmentSeverity,
    priority: PriorityLevel,
    applied_rules: list[AppliedAssessmentRule],
    is_provisional: bool,
    policy: AssessmentPolicy,
) -> tuple[
    float,
    AssessmentConfidenceLevel,
    float,
    AssessmentConfidenceLevel,
    bool,
    bool,
    list[str],
]:
    """Compute separate severity & priority confidence scores plus review reasons."""
    cw = policy.confidence_weights
    reliability = _compute_reliability(bundle)
    consistency = 1.0 - min(0.8, 0.35 * len(bundle.contradictions))
    freshness = bundle.evidence_freshness_score

    if severity_coverage <= 0.0 and not applied_rules:
        sev_conf = 0.0
    else:
        raw_sev = (
            cw.evidence_coverage * severity_coverage
            + cw.evidence_reliability * reliability
            + cw.evidence_consistency * consistency
            + cw.evidence_freshness * freshness
        )
        sev_conf = max(0.0, min(1.0, raw_sev - environment.confidence_penalty))

    if priority_coverage <= 0.0 and not any(r.rule_type == "priority_escalation" for r in applied_rules):
        pri_conf = 0.0
    else:
        raw_pri = (
            cw.evidence_coverage * priority_coverage
            + cw.evidence_reliability * reliability
            + cw.evidence_consistency * consistency
            + cw.evidence_freshness * freshness
        )
        pri_conf = max(0.0, min(1.0, raw_pri - environment.confidence_penalty))

    sev_conf = round(sev_conf, 4)
    pri_conf = round(pri_conf, 4)
    sev_level = confidence_level_for_score(sev_conf, policy)
    pri_level = confidence_level_for_score(pri_conf, policy)

    # Discrepancy check (reported vs assessed severity)
    discrepancy = False
    review_reasons: list[str] = []
    if (
        bundle.reported_severity is not None
        and assessed_severity != AssessmentSeverity.UNKNOWN
        and bundle.reported_severity != assessed_severity
    ):
        discrepancy = True
        review_reasons.append(
            f"Reported severity ({bundle.reported_severity.value}) differs from assessed severity ({assessed_severity.value})."
        )
        if SEVERITY_RANK[assessed_severity] < SEVERITY_RANK[bundle.reported_severity]:
            review_reasons.append(
                "Proposed severity is lower than reported severity; automatic downgrade is disabled."
            )

    if assessed_severity == AssessmentSeverity.UNKNOWN:
        review_reasons.append("Assessed severity is UNKNOWN due to insufficient evidence.")
    if priority == PriorityLevel.UNKNOWN:
        review_reasons.append("Assessed priority is UNKNOWN due to incomplete impact or urgency evidence.")
    if is_provisional:
        review_reasons.append("Assessment is provisional because missing evidence spans multiple severity bands.")
    if sev_conf < policy.high_confidence:
        review_reasons.append(
            f"Severity confidence ({sev_conf:.2f}) is below high-confidence threshold ({policy.high_confidence:.2f})."
        )
    if pri_conf < policy.high_confidence and priority != PriorityLevel.UNKNOWN:
        review_reasons.append(
            f"Priority confidence ({pri_conf:.2f}) is below high-confidence threshold ({policy.high_confidence:.2f})."
        )
    if bundle.contradictions:
        review_reasons.append("Contradictory evidence detected across incident observations.")
    if not environment.verified and environment.source.startswith("naming_inference:"):
        review_reasons.append(
            f"Environment ({environment.value.value}) was inferred from naming without authoritative inventory."
        )
    if not criticality.verified:
        review_reasons.append("Service criticality is unavailable from authoritative inventory.")
    if any(r.rule_type in ("severity_escalation", "priority_escalation") for r in applied_rules):
        review_reasons.append("Critical escalation rule triggered; operator confirmation required.")

    # Deduplicate preserving order
    dedup_reasons: list[str] = list(dict.fromkeys(review_reasons))
    requires_review = bool(dedup_reasons)

    return sev_conf, sev_level, pri_conf, pri_level, discrepancy, requires_review, dedup_reasons
