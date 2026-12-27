"""Technical impact, business impact, affected scope, operational risk & combined impact."""

from agents.triage.assessment.enums import (
    EnvironmentLevel,
    ImpactLevel,
    ScopeLevel,
)
from agents.triage.assessment.evidence_extractor import ExtractedAssessmentEvidence
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    AffectedScopeAssessment,
    BusinessImpactDetail,
    EnvironmentResolution,
    ImpactAssessment,
    OperationalRiskDetail,
    ServiceCriticalityResolution,
    TechnicalImpactDetail,
)


def _impact_level_from_score(score: float | None, policy: AssessmentPolicy) -> ImpactLevel:
    if score is None:
        return ImpactLevel.UNKNOWN
    t = policy.impact_thresholds
    if score >= t.critical:
        return ImpactLevel.CRITICAL
    if score >= t.high:
        return ImpactLevel.HIGH
    if score >= t.medium:
        return ImpactLevel.MEDIUM
    return ImpactLevel.LOW


def analyze_technical_impact(
    bundle: ExtractedAssessmentEvidence,
    policy: AssessmentPolicy,
) -> TechnicalImpactDetail:
    scores: list[float] = []
    reasons: list[str] = []

    if bundle.signals.get("confirmed_major_data_loss"):
        scores.append(95.0)
        reasons.append("confirmed major data loss")
    if bundle.signals.get("confirmed_security_compromise"):
        scores.append(95.0)
        reasons.append("confirmed active security compromise")
    if bundle.signals.get("service_unavailable"):
        scores.append(90.0)
        reasons.append("service unavailability/outage")
    if bundle.availability_pct is not None:
        if bundle.availability_pct < 50.0:
            scores.append(95.0)
        elif bundle.availability_pct < 95.0:
            scores.append(75.0)
        elif bundle.availability_pct < 99.5:
            scores.append(45.0)
        else:
            scores.append(10.0)
        reasons.append(f"availability={bundle.availability_pct:.2f}%")
    if bundle.signals.get("service_degradation"):
        scores.append(68.0)
        reasons.append("service degradation")
    if bundle.error_rate_pct is not None and bundle.error_rate_pct > 0:
        if bundle.error_rate_pct >= 25.0:
            scores.append(82.0)
        elif bundle.error_rate_pct >= 5.0:
            scores.append(66.0)
        elif bundle.error_rate_pct >= 1.0:
            scores.append(45.0)
        else:
            scores.append(20.0)
        reasons.append(f"error_rate={bundle.error_rate_pct:.2f}%")
    if bundle.signals.get("http_5xx_observed") and not bundle.signals.get("service_degradation"):
        scores.append(55.0)
        reasons.append("HTTP 5xx errors")
    if bundle.signals.get("failed_health_probe"):
        scores.append(50.0)
        reasons.append("failed health probe / container crash")
    if bundle.signals.get("network_degradation"):
        scores.append(48.0)
        reasons.append("network degradation")

    # Resource saturation alone does NOT prove service unavailability (keep moderate/low).
    if bundle.signals.get("resource_saturation") and not scores:
        scores.append(35.0 if (bundle.max_resource_pct or 0.0) >= 95.0 else 25.0)
        reasons.append(f"resource utilization {bundle.max_resource_pct:.1f}% without confirmed outage")

    if bundle.signals.get("informational_only") and not scores:
        return TechnicalImpactDetail(
            level=ImpactLevel.LOW,
            score=5.0,
            explanation="Affirmative evidence indicates negligible/informational technical impact.",
        )

    if not scores:
        return TechnicalImpactDetail(
            level=ImpactLevel.UNKNOWN,
            score=None,
            explanation="Insufficient direct technical impact evidence to score reliably.",
        )

    # Bounded aggregate: strongest observed symptom + small corroboration bonus for distinct signals.
    scores.sort(reverse=True)
    combined = min(100.0, scores[0] + min(10.0, (len(scores) - 1) * 3.0))
    return TechnicalImpactDetail(
        level=_impact_level_from_score(combined, policy),
        score=round(combined, 2),
        explanation="Technical impact derived from: " + ", ".join(reasons) + ".",
    )


def analyze_business_impact(
    bundle: ExtractedAssessmentEvidence,
    policy: AssessmentPolicy,
) -> BusinessImpactDetail:
    scores: list[float] = []
    reasons: list[str] = []
    missing: list[str] = []

    if bundle.signals.get("regulatory_or_financial_impact"):
        scores.append(90.0)
        reasons.append("confirmed regulatory/financial impact")
    if bundle.signals.get("failed_business_transactions"):
        scores.append(85.0)
        reasons.append("failed business transactions")
    if bundle.signals.get("customer_facing_disruption"):
        scores.append(85.0 if bundle.signals.get("widespread_scope") else 72.0)
        reasons.append("customer-facing disruption")
    if bundle.signals.get("internal_disruption"):
        scores.append(40.0)
        reasons.append("internal operational disruption")
    if bundle.signals.get("informational_only") and not scores:
        return BusinessImpactDetail(
            level=ImpactLevel.LOW,
            score=5.0,
            missing_fields=[],
            explanation="Affirmative evidence indicates no business or customer disruption.",
        )

    if not scores:
        missing.append("business_impact")
        return BusinessImpactDetail(
            level=ImpactLevel.UNKNOWN,
            score=None,
            missing_fields=missing,
            explanation="Business impact could not be established from available trusted evidence; no revenue or customer losses invented.",
        )

    final_score = round(min(100.0, max(scores)), 2)
    return BusinessImpactDetail(
        level=_impact_level_from_score(final_score, policy),
        score=final_score,
        missing_fields=[],
        explanation="Business impact derived from: " + ", ".join(reasons) + ".",
    )


def analyze_affected_scope(
    bundle: ExtractedAssessmentEvidence,
    environment: EnvironmentResolution,
) -> AffectedScopeAssessment:
    counts = bundle.counts
    users = counts.get("affected_users")
    hosts = counts.get("affected_hosts")
    pods = counts.get("affected_pods")
    services = counts.get("affected_services")
    regions = counts.get("affected_regions")
    envs = counts.get("affected_environments")
    tenants = counts.get("affected_tenants")

    level = ScopeLevel.UNKNOWN
    score: float | None = None
    basis: str = bundle.scope_basis
    explanation_parts: list[str] = []

    if bundle.scope_hint == ScopeLevel.GLOBAL or (regions is not None and regions >= 2):
        level = ScopeLevel.GLOBAL
        score = 95.0
        explanation_parts.append("global or multi-region impact explicitly evidenced")
    elif (
        bundle.scope_hint == ScopeLevel.WIDESPREAD
        or (users is not None and users >= 1000)
        or (services is not None and services >= 3)
        or (hosts is not None and hosts >= 10)
        or (tenants is not None and tenants >= 5)
    ):
        level = ScopeLevel.WIDESPREAD
        score = 85.0
        explanation_parts.append("widespread scope explicitly evidenced")
    elif (
        (users is not None and users >= 50)
        or (hosts is not None and hosts >= 2)
        or (pods is not None and pods >= 2)
        or (services is not None and services >= 2)
        or (tenants is not None and tenants >= 2)
    ):
        level = ScopeLevel.LIMITED
        score = 55.0
        explanation_parts.append("limited multi-entity impact explicitly evidenced")
    elif (
        bundle.scope_hint == ScopeLevel.ISOLATED
        or hosts == 1
        or pods == 1
        or (users is not None and 0 < users < 50)
    ):
        level = ScopeLevel.ISOLATED
        score = 25.0
        explanation_parts.append("isolated single-entity scope explicitly evidenced")
    elif bundle.signals.get("informational_only") or (users == 0 and hosts == 0):
        level = ScopeLevel.NONE
        score = 5.0
        explanation_parts.append("no affected entities reported")

    if level == ScopeLevel.UNKNOWN:
        return AffectedScopeAssessment(
            level=ScopeLevel.UNKNOWN,
            score=None,
            source_basis="unknown",
            affected_users=users,
            affected_hosts=hosts,
            affected_pods=pods,
            affected_services=services,
            affected_regions=regions,
            affected_environments=envs,
            affected_tenants=tenants,
            explanation="Blast radius could not be determined from available explicit counts or scope statements.",
        )

    # Non-production isolated/limited failures carry lower operational blast radius.
    if environment.value in (EnvironmentLevel.DEVELOPMENT, EnvironmentLevel.TEST) and environment.verified:
        score = round(max(10.0, score * 0.55), 2) if score is not None else None
        explanation_parts.append(f"reduced for verified {environment.value} environment")

    if basis == "unknown":
        basis = "reported"

    if level in (ScopeLevel.WIDESPREAD, ScopeLevel.GLOBAL):
        bundle.signals["widespread_scope"] = True

    return AffectedScopeAssessment(
        level=level,
        score=score,
        source_basis=basis,  # type: ignore[arg-type]
        affected_users=users,
        affected_hosts=hosts,
        affected_pods=pods,
        affected_services=services,
        affected_regions=regions,
        affected_environments=envs,
        affected_tenants=tenants,
        explanation=f"Scope assessed as {level.value} ({'; '.join(explanation_parts)}).",
    )


def analyze_operational_risk(
    bundle: ExtractedAssessmentEvidence,
    environment: EnvironmentResolution,
    criticality: ServiceCriticalityResolution,
) -> OperationalRiskDetail:
    scores: list[float] = []
    reasons: list[str] = []

    if bundle.signals.get("confirmed_major_data_loss"):
        scores.append(95.0)
        reasons.append("confirmed data integrity loss")
    if bundle.signals.get("confirmed_security_compromise"):
        scores.append(95.0)
        reasons.append("confirmed active security exposure")
    if bundle.signals.get("redundancy_loss"):
        scores.append(70.0)
        reasons.append("loss of redundancy")
    if bundle.cert_expiry_days is not None:
        if bundle.cert_expiry_days <= 3:
            scores.append(80.0)
        elif bundle.cert_expiry_days <= 7:
            scores.append(62.0)
        elif bundle.cert_expiry_days <= 30:
            scores.append(40.0)
        else:
            scores.append(10.0)
        reasons.append(f"certificate expiring in {bundle.cert_expiry_days:.0f} days")
    if bundle.max_resource_pct is not None and bundle.max_resource_pct >= 80.0:
        if bundle.max_resource_pct >= 95.0:
            scores.append(72.0)
        elif bundle.max_resource_pct >= 90.0:
            scores.append(55.0)
        else:
            scores.append(40.0)
        reasons.append(f"resource saturation at {bundle.max_resource_pct:.1f}%")
    if bundle.deteriorating is True:
        scores.append(70.0)
        reasons.append("explicitly worsening metrics")
    if bundle.signals.get("security_alert") and not bundle.signals.get("cert_expiring"):
        scores.append(45.0)
        reasons.append("unconfirmed security alert")
    if bundle.signals.get("informational_only") and not scores:
        return OperationalRiskDetail(
            score=5.0,
            explanation="Informational event presents negligible demonstrated operational risk.",
        )

    if not scores:
        return OperationalRiskDetail(
            score=None,
            explanation="Insufficient evidence to score operational risk.",
        )

    risk_score = max(scores)
    # Verified PRODUCTION context increases operational risk modestly when evidence already exists;
    # production alone NEVER creates a risk score from empty evidence.
    if environment.value == EnvironmentLevel.PRODUCTION and environment.verified:
        risk_score = min(100.0, risk_score + 8.0)
        reasons.append("verified PRODUCTION risk adjustment")
    elif environment.value in (EnvironmentLevel.DEVELOPMENT, EnvironmentLevel.TEST) and environment.verified:
        risk_score = max(5.0, risk_score - 15.0)
        reasons.append(f"verified {environment.value} risk adjustment")
    if criticality.verified and criticality.score is not None and criticality.score >= 80.0:
        risk_score = min(100.0, risk_score + 5.0)

    return OperationalRiskDetail(
        score=round(risk_score, 2),
        explanation="Operational risk derived from: " + ", ".join(reasons) + ".",
    )


def analyze_combined_impact(
    technical: TechnicalImpactDetail,
    business: BusinessImpactDetail,
    scope: AffectedScopeAssessment,
    policy: AssessmentPolicy,
) -> ImpactAssessment:
    """Combine technical (40%), business (35%), and scope (25%) without substituting 0 for unknowns."""
    w = policy.impact_weights
    factors: list[tuple[str, float, float | None]] = [
        ("technical_impact", w.technical_impact, technical.score),
        ("business_impact", w.business_impact, business.score),
        ("affected_scope", w.affected_scope, scope.score),
    ]
    known_weight = sum(wt for _name, wt, val in factors if val is not None)
    missing = [name for name, _wt, val in factors if val is None]

    if known_weight <= 0.0:
        return ImpactAssessment(
            level=ImpactLevel.UNKNOWN,
            score=None,
            technical_impact_score=technical.score,
            business_impact_score=business.score,
            affected_scope_score=scope.score,
            evidence_coverage=0.0,
            missing_fields=missing,
            explanation="Impact is UNKNOWN because technical impact, business impact, and affected scope are all unavailable.",
        )

    weighted_sum = sum(wt * val for _name, wt, val in factors if val is not None)
    normalized_score = round(weighted_sum / known_weight, 2)

    if known_weight < policy.min_impact_coverage:
        return ImpactAssessment(
            level=ImpactLevel.UNKNOWN,
            score=normalized_score,
            technical_impact_score=technical.score,
            business_impact_score=business.score,
            affected_scope_score=scope.score,
            evidence_coverage=round(known_weight, 4),
            missing_fields=missing,
            explanation=(
                f"Impact evidence coverage ({known_weight:.2f}) is below minimum threshold "
                f"({policy.min_impact_coverage:.2f}); missing {', '.join(missing)}."
            ),
        )

    level = _impact_level_from_score(normalized_score, policy)
    return ImpactAssessment(
        level=level,
        score=normalized_score,
        technical_impact_score=technical.score,
        business_impact_score=business.score,
        affected_scope_score=scope.score,
        evidence_coverage=round(known_weight, 4),
        missing_fields=missing,
        explanation=(
            f"Impact assessed as {level.value} (score {normalized_score:.1f}/100, "
            f"coverage {known_weight:.0%})."
            + (f" Missing: {', '.join(missing)}." if missing else "")
        ),
    )
