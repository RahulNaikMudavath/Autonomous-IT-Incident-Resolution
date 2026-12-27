"""Deterministic explanation generator for Step 1.4 assessment decisions."""

from agents.triage.assessment.enums import (
    AssessmentSeverity,
    AssessmentStatus,
    PriorityLevel,
)
from agents.triage.assessment.schemas import (
    AppliedAssessmentRule,
    ContradictionDetail,
    EnvironmentResolution,
    ImpactAssessment,
    ServiceCriticalityResolution,
    UrgencyAssessment,
)


def build_assessment_explanation(
    *,
    status: AssessmentStatus,
    assessed_severity: AssessmentSeverity,
    severity_score: float | None,
    priority: PriorityLevel,
    impact: ImpactAssessment,
    urgency: UrgencyAssessment,
    environment: EnvironmentResolution,
    criticality: ServiceCriticalityResolution,
    evidence_coverage: float,
    missing_fields: list[str],
    contradictions: list[ContradictionDetail],
    applied_rules: list[AppliedAssessmentRule],
    severity_discrepancy: bool,
    reported_severity: str | None,
    review_reasons: list[str],
) -> str:
    if status == AssessmentStatus.DISABLED:
        return (
            "Severity and priority assessment is disabled by configuration "
            "(TRIAGE_ASSESSMENT_ENABLED=false). No severity or priority was calculated."
        )

    parts: list[str] = []
    if assessed_severity == AssessmentSeverity.UNKNOWN:
        parts.append(
            f"Severity could not be determined reliably (evidence coverage {evidence_coverage:.0%})."
        )
    else:
        score_str = f" (score {severity_score:.1f}/100, coverage {evidence_coverage:.0%})" if severity_score is not None else ""
        prefix = "Provisional severity" if status == AssessmentStatus.PROVISIONAL else "Assessed severity"
        parts.append(f"{prefix}: {assessed_severity.value}{score_str}.")

    parts.append(
        f"Impact: {impact.level.value}; Urgency: {urgency.level.value}; Priority: {priority.value}."
    )

    if environment.verified or environment.source.startswith("naming_inference:"):
        env_tag = "verified" if environment.verified else "inferred"
        parts.append(f"Environment: {environment.value.value} ({env_tag} via {environment.source}).")
    if criticality.verified:
        parts.append(f"Service criticality: {criticality.tier.value}.")

    for rule in applied_rules:
        parts.append(f"Applied {rule.rule_id}: {rule.explanation}")

    if severity_discrepancy and reported_severity:
        parts.append(
            f"Discrepancy detected with reported severity '{reported_severity}'; original record was not modified."
        )
    if contradictions:
        parts.append(f"{len(contradictions)} contradiction(s) detected in incident evidence.")
    if missing_fields:
        parts.append(f"Missing factors: {', '.join(missing_fields)}.")
    if review_reasons:
        parts.append("Human review recommended.")

    return " ".join(parts)[:2000]
