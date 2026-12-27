"""Step 1.4 Severity & Priority Assessment orchestrating engine."""

from datetime import datetime, timezone

from agents.triage.assessment.confidence import compute_assessment_confidence
from agents.triage.assessment.criticality_resolver import resolve_service_criticality
from agents.triage.assessment.enums import (
    AssessmentBasis,
    AssessmentConfidenceLevel,
    AssessmentSeverity,
    AssessmentStatus,
    EvidenceTrustLevel,
    EvidenceType,
    ImpactLevel,
    PriorityLevel,
    UrgencyLevel,
)
from agents.triage.assessment.environment_resolver import resolve_environment
from agents.triage.assessment.evidence_extractor import extract_assessment_evidence
from agents.triage.assessment.explanations import build_assessment_explanation
from agents.triage.assessment.impact_analyzer import (
    analyze_affected_scope,
    analyze_business_impact,
    analyze_combined_impact,
    analyze_operational_risk,
    analyze_technical_impact,
)
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.priority_matrix import resolve_priority
from agents.triage.assessment.schemas import (
    AffectedScopeAssessment,
    BusinessImpactDetail,
    EnvironmentResolution,
    FactorScores,
    ImpactAssessment,
    OperationalRiskDetail,
    ServiceCriticalityResolution,
    ServiceMetadataInput,
    SeverityPriorityAssessment,
    SLATargetEvaluation,
    TechnicalImpactDetail,
    UrgencyAssessment,
)
from agents.triage.assessment.severity_scorer import score_severity
from agents.triage.assessment.sla_evaluator import evaluate_sla
from agents.triage.assessment.urgency_analyzer import analyze_urgency
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.schemas import NormalizedIncident


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class AssessmentEngine:
    """Deterministic, policy-driven, explainable severity & priority assessment engine."""

    def __init__(self, *, policy: AssessmentPolicy | None = None) -> None:
        self.policy = policy if policy is not None else AssessmentPolicy()

    def assess(
        self,
        incident: NormalizedIncident,
        *,
        classification: ClassificationResult | None = None,
        policy_override: AssessmentPolicy | None = None,
        service_metadata: ServiceMetadataInput | None = None,
        assessment_basis: AssessmentBasis = AssessmentBasis.CURRENT_STATE,
        assessed_at: datetime | None = None,
    ) -> SeverityPriorityAssessment:
        """Assess severity, impact, urgency, priority, SLA, and confidence without mutating inputs."""
        policy = policy_override if policy_override is not None else self.policy
        now = (assessed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = _utc_iso(now)

        if not policy.enabled:
            empty_impact = ImpactAssessment(
                level=ImpactLevel.UNKNOWN,
                explanation="Assessment disabled by configuration.",
            )
            empty_urgency = UrgencyAssessment(
                level=UrgencyLevel.UNKNOWN,
                explanation="Assessment disabled by configuration.",
            )
            return SeverityPriorityAssessment(
                policy_version=policy.policy_version,
                assessment_status=AssessmentStatus.DISABLED,
                assessment_basis=assessment_basis,
                reported_severity=incident.reported_severity,
                assessed_severity=AssessmentSeverity.UNKNOWN,
                suggested_severity=AssessmentSeverity.UNKNOWN,
                effective_severity=None,
                severity_score=None,
                severity_confidence=0.0,
                severity_confidence_level=AssessmentConfidenceLevel.NONE,
                impact=empty_impact,
                urgency=empty_urgency,
                priority=PriorityLevel.UNKNOWN,
                suggested_priority=PriorityLevel.UNKNOWN,
                priority_confidence=0.0,
                priority_confidence_level=AssessmentConfidenceLevel.NONE,
                environment=EnvironmentResolution(),
                service_criticality=ServiceCriticalityResolution(),
                affected_scope=AffectedScopeAssessment(
                    explanation="Assessment disabled by configuration."
                ),
                technical_impact=TechnicalImpactDetail(
                    explanation="Assessment disabled by configuration."
                ),
                business_impact=BusinessImpactDetail(
                    explanation="Assessment disabled by configuration."
                ),
                operational_risk=OperationalRiskDetail(
                    explanation="Assessment disabled by configuration."
                ),
                sla=SLATargetEvaluation(
                    policy_id=policy.sla_policy.policy_id,
                    policy_version=policy.sla_policy.policy_version,
                    policy_source=policy.sla_policy.policy_source,
                    is_contractual=False,
                    assessed_at=now_iso,
                    warnings=["Assessment disabled by configuration."],
                ),
                evidence_coverage=0.0,
                factor_scores=FactorScores(
                    known_weight=0.0,
                    missing_weight=1.0,
                    observed_weighted_contribution=0.0,
                    available_evidence_score=None,
                    min_possible_score=0.0,
                    max_possible_score=100.0,
                ),
                missing_fields=[],
                requires_human_review=True,
                review_reasons=["Assessment is disabled by configuration."],
                explanation=build_assessment_explanation(
                    status=AssessmentStatus.DISABLED,
                    assessed_severity=AssessmentSeverity.UNKNOWN,
                    severity_score=None,
                    priority=PriorityLevel.UNKNOWN,
                    impact=empty_impact,
                    urgency=empty_urgency,
                    environment=EnvironmentResolution(),
                    criticality=ServiceCriticalityResolution(),
                    evidence_coverage=0.0,
                    missing_fields=[],
                    contradictions=[],
                    applied_rules=[],
                    severity_discrepancy=False,
                    reported_severity=incident.reported_severity,
                    review_reasons=["Assessment is disabled by configuration."],
                ),
                warnings=["Severity and priority assessment is disabled by configuration."],
                assessed_at=now_iso,
            )

        # Resolve service metadata (explicit param > policy inventory)
        svc_meta = service_metadata
        if svc_meta is None and incident.service:
            svc_meta = policy.service_inventory.get(incident.service.strip().lower())

        # 1. Extract traceable, sanitized evidence
        bundle = extract_assessment_evidence(
            incident,
            classification=classification,
            policy=policy,
            basis=assessment_basis,
            assessed_at=now,
            service_metadata=svc_meta,
        )

        # 2. Resolve environment & service criticality
        env = resolve_environment(incident, policy, svc_meta)
        crit = resolve_service_criticality(incident, policy, svc_meta)
        if crit.verified:
            bundle.signals["is_tier0_service"] = crit.tier.value == "TIER_0"
            bundle.add_evidence(
                source_field=crit.source,
                observed_value=f"{incident.service or 'service'}={crit.tier.value}",
                evidence_type=EvidenceType.DIRECT_OBSERVATION,
                trust_level=EvidenceTrustLevel.AUTHORITATIVE,
                factor="service_criticality",
                contribution_score=crit.score or 0.0,
                rule_id="EV_SERVICE_CRITICALITY",
                explanation=f"Trusted service criticality tier {crit.tier.value} from {crit.source}.",
            )

        # 3. Impact & operational risk analyzers
        technical = analyze_technical_impact(bundle, policy)
        business = analyze_business_impact(bundle, policy)
        scope = analyze_affected_scope(bundle, env)
        risk = analyze_operational_risk(bundle, env, crit)
        impact = analyze_combined_impact(technical, business, scope, policy)

        # 4. Urgency analyzer (independent from proposed priority target)
        urgency = analyze_urgency(bundle, policy, basis=assessment_basis, assessed_at=now)

        # 5. Severity scoring & escalation rules
        (
            assessed_sev,
            severity_score,
            factor_scores,
            sev_rules,
            is_provisional,
            missing_fields,
        ) = score_severity(
            technical=technical,
            business=business,
            scope=scope,
            criticality=crit,
            risk=risk,
            bundle=bundle,
            policy=policy,
        )

        # 6. Priority determination from 16-entry Impact x Urgency matrix
        priority, pri_rules, pri_warnings = resolve_priority(
            impact_level=impact.level,
            urgency_level=urgency.level,
            assessed_severity=assessed_sev,
            policy=policy,
            evidence=bundle.evidence,
            signals=bundle.signals,
        )
        applied_rules = [*sev_rules, *pri_rules]

        # 7. SLA evaluation (independent response & resolution targets)
        sla = evaluate_sla(
            priority=priority,
            bundle=bundle,
            sla_policy=policy.sla_policy,
            assessed_at=now,
        )

        # 8. Assessment confidence (independent from classification confidence)
        priority_cov = round(0.5 * (impact.evidence_coverage + urgency.evidence_coverage), 4)
        (
            sev_conf,
            sev_conf_level,
            pri_conf,
            pri_conf_level,
            discrepancy,
            requires_review,
            review_reasons,
        ) = compute_assessment_confidence(
            severity_coverage=factor_scores.known_weight,
            priority_coverage=priority_cov,
            bundle=bundle,
            environment=env,
            criticality=crit,
            assessed_severity=assessed_sev,
            priority=priority,
            applied_rules=applied_rules,
            is_provisional=is_provisional,
            policy=policy,
        )

        # Combine status clearly
        if assessed_sev == AssessmentSeverity.UNKNOWN and priority == PriorityLevel.UNKNOWN:
            status = AssessmentStatus.INSUFFICIENT_EVIDENCE
        elif is_provisional or (assessed_sev == AssessmentSeverity.UNKNOWN) or (priority == PriorityLevel.UNKNOWN):
            status = AssessmentStatus.PROVISIONAL
        else:
            status = AssessmentStatus.ASSESSED

        all_warnings = list(dict.fromkeys([*bundle.warnings, *pri_warnings, *sla.warnings]))
        explanation = build_assessment_explanation(
            status=status,
            assessed_severity=assessed_sev,
            severity_score=severity_score,
            priority=priority,
            impact=impact,
            urgency=urgency,
            environment=env,
            criticality=crit,
            evidence_coverage=factor_scores.known_weight,
            missing_fields=missing_fields,
            contradictions=bundle.contradictions,
            applied_rules=applied_rules,
            severity_discrepancy=discrepancy,
            reported_severity=incident.reported_severity,
            review_reasons=review_reasons,
        )

        return SeverityPriorityAssessment(
            policy_version=policy.policy_version,
            assessment_status=status,
            assessment_basis=assessment_basis,
            reported_severity=incident.reported_severity,
            assessed_severity=assessed_sev,
            suggested_severity=assessed_sev,
            effective_severity=None,  # Authorized downstream policy only; never mutates DB record.
            severity_score=severity_score,
            severity_confidence=sev_conf,
            severity_confidence_level=sev_conf_level,
            impact=impact,
            urgency=urgency,
            priority=priority,
            suggested_priority=priority,
            priority_confidence=pri_conf,
            priority_confidence_level=pri_conf_level,
            environment=env,
            service_criticality=crit,
            affected_scope=scope,
            technical_impact=technical,
            business_impact=business,
            operational_risk=risk,
            sla=sla,
            evidence_coverage=factor_scores.known_weight,
            factor_scores=factor_scores,
            evidence=bundle.evidence,
            applied_rules=applied_rules,
            missing_fields=missing_fields,
            contradictions=bundle.contradictions,
            severity_discrepancy=discrepancy,
            requires_human_review=requires_review,
            review_reasons=review_reasons,
            explanation=explanation,
            warnings=all_warnings,
            assessed_at=now_iso,
        )
