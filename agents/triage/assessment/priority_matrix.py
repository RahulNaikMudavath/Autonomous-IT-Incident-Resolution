"""Priority matrix resolver and explicit critical escalation rules."""

from agents.triage.assessment.enums import (
    AssessmentSeverity,
    ImpactLevel,
    PRIORITY_RANK,
    PriorityLevel,
    UrgencyLevel,
)
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    AppliedAssessmentRule,
    AssessmentEvidenceItem,
)


def resolve_priority(
    *,
    impact_level: ImpactLevel,
    urgency_level: UrgencyLevel,
    assessed_severity: AssessmentSeverity,
    policy: AssessmentPolicy,
    evidence: list[AssessmentEvidenceItem],
    signals: dict[str, bool],
) -> tuple[PriorityLevel, list[AppliedAssessmentRule], list[str]]:
    """Resolve P1–P5 from validated 16-entry impact x urgency matrix plus safety escalations."""
    applied_rules: list[AppliedAssessmentRule] = []
    warnings: list[str] = []

    if impact_level == ImpactLevel.UNKNOWN or urgency_level == UrgencyLevel.UNKNOWN:
        priority = PriorityLevel.UNKNOWN
    else:
        key = f"{impact_level.value}:{urgency_level.value}"
        priority = policy.priority_matrix[key]

    # Explicit documented priority escalations for verified critical conditions.
    if policy.enable_critical_escalations:
        esc_id: str | None = None
        esc_reason: str | None = None
        esc_ev: list[str] = []

        if signals.get("confirmed_security_compromise"):
            esc_id = "ESC_PRIORITY_CRITICAL_COMPROMISE"
            esc_reason = "Confirmed active critical security compromise escalated priority to P1."
            esc_ev = [e.evidence_id for e in evidence if e.rule_id == "EV_SECURITY_COMPROMISE"]
        elif signals.get("confirmed_major_data_loss"):
            esc_id = "ESC_PRIORITY_MAJOR_DATA_LOSS"
            esc_reason = "Confirmed major data loss escalated priority to P1."
            esc_ev = [e.evidence_id for e in evidence if e.rule_id == "EV_MAJOR_DATA_LOSS"]
        elif (
            signals.get("service_unavailable")
            and signals.get("is_tier0_service")
            and signals.get("widespread_scope")
        ):
            esc_id = "ESC_PRIORITY_TIER0_OUTAGE"
            esc_reason = (
                "Confirmed widespread outage on a TIER_0 mission-critical service escalated priority to P1."
            )
            esc_ev = [
                e.evidence_id
                for e in evidence
                if e.rule_id in ("EV_SERVICE_UNAVAILABLE", "EV_SERVICE_CRITICALITY", "EV_SCOPE_COUNT")
            ]

        if esc_id and esc_reason and PRIORITY_RANK[priority] < PRIORITY_RANK[PriorityLevel.P1]:
            applied_rules.append(
                AppliedAssessmentRule(
                    rule_id=esc_id,
                    policy_version=policy.policy_version,
                    rule_type="priority_escalation",
                    triggering_evidence_ids=esc_ev,
                    previous_value=priority.value,
                    resulting_value=PriorityLevel.P1.value,
                    explanation=esc_reason,
                )
            )
            priority = PriorityLevel.P1

    if priority == PriorityLevel.UNKNOWN and assessed_severity != AssessmentSeverity.UNKNOWN:
        warnings.append(
            "Priority could not be finalized because impact or urgency evidence is incomplete."
        )

    return priority, applied_rules, warnings
