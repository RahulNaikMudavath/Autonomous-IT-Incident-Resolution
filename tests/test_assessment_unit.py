"""Unit tests for Step 1.4 Severity & Priority Assessment modules."""

from datetime import datetime, timedelta, timezone

from pydantic import ValidationError
import pytest

from agents.triage.assessment import (
    AssessmentBasis,
    AssessmentConfidenceLevel,
    AssessmentEngine,
    AssessmentPolicy,
    AssessmentPolicyRegistry,
    AssessmentSeverity,
    AssessmentStatus,
    ConfidenceWeights,
    DEFAULT_PRIORITY_MATRIX,
    EnvironmentLevel,
    ImpactLevel,
    ImpactWeights,
    PriorityLevel,
    SLAPolicy,
    SLAStatus,
    ScopeLevel,
    ServiceCriticalityTier,
    ServiceMetadataInput,
    SeverityWeights,
    UrgencyLevel,
    UrgencyWeights,
    map_reported_severity,
)
from agents.triage.assessment.environment_resolver import resolve_environment
from agents.triage.assessment.priority_matrix import resolve_priority
from agents.triage.assessment.sla_evaluator import evaluate_sla
from agents.triage.assessment.evidence_extractor import extract_assessment_evidence
from agents.triage.classification import IncidentClassifier
from agents.triage.normalizer import finalize_normalized_incident
from agents.triage.schemas import NormalizedIncident

FIXED_NOW = datetime(2026, 12, 27, 4, 0, 0, tzinfo=timezone.utc)


def _inc(
    *,
    incident_id: str = "INC-TEST",
    title: str = "Test incident",
    description: str = "",
    service: str | None = None,
    host: str | None = None,
    environment: str | None = None,
    reported_severity: str | None = None,
    status: str | None = "Investigating",
    occurred_at: str | None = "2026-12-27T03:50:00Z",
    labels: dict | None = None,
    annotations: dict | None = None,
    metrics: list | None = None,
    logs: list | None = None,
    metadata: dict | None = None,
) -> NormalizedIncident:
    return finalize_normalized_incident(
        incident_id=incident_id,
        source="manual",
        title=title,
        description=description,
        service=service,
        host=host,
        environment=environment,
        reported_severity=reported_severity,  # type: ignore[arg-type]
        status=status,
        occurred_at=occurred_at,
        labels=labels or {},
        annotations=annotations or {},
        metrics=metrics or [],
        logs=logs or [],
        metadata=metadata or {},
    )


# ---- Policy & Schema Validation ----
def test_policy_validation_rejects_bad_weights_thresholds_and_matrix():
    with pytest.raises(ValidationError):
        SeverityWeights(technical_impact=0.50, business_impact=0.25, affected_scope=0.20, service_criticality=0.15, operational_risk=0.10)
    with pytest.raises(ValidationError):
        ImpactWeights(technical_impact=0.50, business_impact=0.50, affected_scope=0.50)
    with pytest.raises(ValidationError):
        UrgencyWeights(time_sensitivity=0.10, deterioration=0.10, ongoing_disruption=0.10, workaround_availability=0.10, sla_pressure=0.10)
    with pytest.raises(ValidationError):
        ConfidenceWeights(evidence_coverage=0.9, evidence_reliability=0.3, evidence_consistency=0.2, evidence_freshness=0.1)
    with pytest.raises(ValidationError):
        AssessmentPolicy(min_confidence=0.85, high_confidence=0.60)
    bad_matrix = dict(DEFAULT_PRIORITY_MATRIX)
    del bad_matrix["LOW:LOW"]
    with pytest.raises(ValidationError):
        AssessmentPolicy(priority_matrix=bad_matrix)
    with pytest.raises(ValidationError):
        SLAPolicy(targets={})

    reg = AssessmentPolicyRegistry()
    assert reg.get().policy_version == "1.0.0"
    with pytest.raises(ValueError):
        reg.register("1.0.0", AssessmentPolicy())
    with pytest.raises(ValueError):
        reg.get("9.9.9")


def test_reported_severity_mapping_preserves_distinct_taxonomy():
    assert map_reported_severity("Critical") == AssessmentSeverity.CRITICAL
    assert map_reported_severity("high") == AssessmentSeverity.HIGH
    assert map_reported_severity("Medium") == AssessmentSeverity.MEDIUM
    assert map_reported_severity("Low") == AssessmentSeverity.LOW
    assert map_reported_severity(None) is None


# ---- All 16 Impact x Urgency Matrix Combinations ----
@pytest.mark.parametrize(
    ("impact", "urgency", "expected"),
    [
        (ImpactLevel.CRITICAL, UrgencyLevel.LOW, PriorityLevel.P3),
        (ImpactLevel.CRITICAL, UrgencyLevel.MEDIUM, PriorityLevel.P2),
        (ImpactLevel.CRITICAL, UrgencyLevel.HIGH, PriorityLevel.P1),
        (ImpactLevel.CRITICAL, UrgencyLevel.CRITICAL, PriorityLevel.P1),
        (ImpactLevel.HIGH, UrgencyLevel.LOW, PriorityLevel.P3),
        (ImpactLevel.HIGH, UrgencyLevel.MEDIUM, PriorityLevel.P2),
        (ImpactLevel.HIGH, UrgencyLevel.HIGH, PriorityLevel.P2),
        (ImpactLevel.HIGH, UrgencyLevel.CRITICAL, PriorityLevel.P1),
        (ImpactLevel.MEDIUM, UrgencyLevel.LOW, PriorityLevel.P4),
        (ImpactLevel.MEDIUM, UrgencyLevel.MEDIUM, PriorityLevel.P3),
        (ImpactLevel.MEDIUM, UrgencyLevel.HIGH, PriorityLevel.P2),
        (ImpactLevel.MEDIUM, UrgencyLevel.CRITICAL, PriorityLevel.P2),
        (ImpactLevel.LOW, UrgencyLevel.LOW, PriorityLevel.P5),
        (ImpactLevel.LOW, UrgencyLevel.MEDIUM, PriorityLevel.P4),
        (ImpactLevel.LOW, UrgencyLevel.HIGH, PriorityLevel.P3),
        (ImpactLevel.LOW, UrgencyLevel.CRITICAL, PriorityLevel.P3),
        (ImpactLevel.UNKNOWN, UrgencyLevel.HIGH, PriorityLevel.UNKNOWN),
        (ImpactLevel.HIGH, UrgencyLevel.UNKNOWN, PriorityLevel.UNKNOWN),
        (ImpactLevel.UNKNOWN, UrgencyLevel.UNKNOWN, PriorityLevel.UNKNOWN),
    ],
)
def test_priority_matrix_all_16_plus_unknowns(impact, urgency, expected):
    pol = AssessmentPolicy()
    pri, rules, _warns = resolve_priority(
        impact_level=impact,
        urgency_level=urgency,
        assessed_severity=AssessmentSeverity.MEDIUM,
        policy=pol,
        evidence=[],
        signals={},
    )
    assert pri == expected
    assert rules == []


# ---- Environment Precedence & Criticality Resolver ----
def test_environment_precedence_and_naming_inference_penalty():
    pol = AssessmentPolicy(
        environment_mappings={"mapped-svc": EnvironmentLevel.STAGING},
        service_inventory={
            "inv-svc": ServiceMetadataInput(
                service_name="inv-svc",
                environment=EnvironmentLevel.PRODUCTION,
                criticality=ServiceCriticalityTier.TIER_0,
            )
        },
    )
    # 1. Service inventory wins over incident.environment and labels
    r1 = resolve_environment(
        _inc(service="inv-svc", environment="DEV", labels={"env": "test"}),
        pol,
    )
    assert r1.value == EnvironmentLevel.PRODUCTION
    assert r1.verified is True
    assert r1.source == "trusted_service_inventory"

    # 2. Naming inference is explicitly unverified with confidence penalty
    r2 = resolve_environment(_inc(host="k8s-prod-09"), pol)
    assert r2.value == EnvironmentLevel.PRODUCTION
    assert r2.verified is False
    assert r2.confidence_penalty > 0.0
    assert r2.source.startswith("naming_inference:")

    # 3. Unknown when nothing matches
    r3 = resolve_environment(_inc(service="alpha-svc", host="node-01"), pol)
    assert r3.value == EnvironmentLevel.UNKNOWN
    assert r3.verified is False


# ---- Scenarios A through J ----
def test_scenario_a_critical_production_outage():
    engine = AssessmentEngine()
    svc = ServiceMetadataInput(
        service_name="payments-core",
        environment=EnvironmentLevel.PRODUCTION,
        criticality=ServiceCriticalityTier.TIER_0,
        customer_facing=True,
    )
    res = engine.assess(
        _inc(
            title="Complete outage on payments-core",
            description="Service unavailable with widespread customer impact and failed business transactions. 5000 affected users, all regions affected. Rapidly worsening, no workaround available.",
            service="payments-core",
            environment="PRODUCTION",
            reported_severity="Critical",
        ),
        service_metadata=svc,
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity == AssessmentSeverity.CRITICAL
    assert res.impact.level == ImpactLevel.CRITICAL
    assert res.urgency.level == UrgencyLevel.CRITICAL
    assert res.priority == PriorityLevel.P1
    assert res.requires_human_review is True
    assert res.severity_score is not None and res.severity_score >= 85.0


def test_scenario_b_high_cpu_with_degradation_not_auto_p1():
    engine = AssessmentEngine()
    svc = ServiceMetadataInput(
        service_name="web-api",
        environment=EnvironmentLevel.PRODUCTION,
        criticality=ServiceCriticalityTier.TIER_1,
    )
    res = engine.assess(
        _inc(
            title="High CPU with significant service degradation",
            description="CPU usage at 94%, error rate 10%, customer-facing degradation affecting 200 affected users. Verified workaround available.",
            service="web-api",
            environment="PRODUCTION",
            reported_severity="High",
        ),
        service_metadata=svc,
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity == AssessmentSeverity.HIGH
    assert res.priority == PriorityLevel.P2
    assert res.priority != PriorityLevel.P1


def test_scenario_c_disk_warning_without_outage_not_critical():
    engine = AssessmentEngine()
    res = engine.assess(
        _inc(
            title="Disk usage at 92% on storage-01",
            description="No outage reported. Disk capacity warning only.",
            reported_severity="High",
        ),
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity != AssessmentSeverity.CRITICAL
    assert res.priority != PriorityLevel.P1
    assert res.technical_impact.score is not None and res.technical_impact.score < 40.0


def test_scenario_d_certificate_expiring_soon_no_outage_assumed():
    engine = AssessmentEngine()
    res = engine.assess(
        _inc(
            title="SSL certificate expiring in 5 days",
            description="TLS certificate validity ending in 5 days on ingress. No current outage.",
            reported_severity="Medium",
        ),
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity != AssessmentSeverity.CRITICAL
    assert res.urgency.time_sensitivity_score is not None and res.urgency.time_sensitivity_score >= 70.0
    assert res.technical_impact.score is None  # No outage invented!


def test_scenario_e_non_production_pod_failure_lower_impact():
    engine = AssessmentEngine()
    dev_svc = ServiceMetadataInput(
        service_name="dev-worker",
        environment=EnvironmentLevel.DEVELOPMENT,
        criticality=ServiceCriticalityTier.TIER_3,
    )
    res = engine.assess(
        _inc(
            title="Isolated pod failure on dev-worker",
            description="CrashLoopBackOff on 1 affected pod. Internal operational disruption. Stable at current rate.",
            service="dev-worker",
            environment="DEVELOPMENT",
            reported_severity="High",
        ),
        service_metadata=dev_svc,
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity in (AssessmentSeverity.LOW, AssessmentSeverity.MEDIUM)
    assert res.priority != PriorityLevel.P1
    assert res.severity_discrepancy is True
    assert res.requires_human_review is True


def test_scenario_f_unknown_business_impact_reduces_confidence_and_flags_review():
    engine = AssessmentEngine()
    res = engine.assess(
        _inc(
            title="Elevated HTTP 502 Bad Gateway errors",
            description="Upstream returning 502 Bad Gateway.",
            reported_severity="High",
        ),
        assessed_at=FIXED_NOW,
    )
    assert res.business_impact.level == ImpactLevel.UNKNOWN
    assert res.business_impact.score is None
    assert "business_impact" in res.missing_fields
    assert res.requires_human_review is True
    assert res.assessment_status in (AssessmentStatus.PROVISIONAL, AssessmentStatus.INSUFFICIENT_EVIDENCE)


def test_scenario_g_recovered_incident_separates_open_severity_from_current_urgency():
    engine = AssessmentEngine()
    svc = ServiceMetadataInput(
        service_name="billing-core",
        environment=EnvironmentLevel.PRODUCTION,
        criticality=ServiceCriticalityTier.TIER_0,
    )
    inc = _inc(
        title="Widespread outage on billing-core",
        description="Service unavailable with failed business transactions and 8000 affected users. Service restored and fully recovered.",
        service="billing-core",
        environment="PRODUCTION",
        status="Resolved",
        reported_severity="Critical",
        occurred_at="2026-12-27T01:00:00Z",
        metadata={
            "acknowledged_at": "2026-12-27T01:05:00Z",
            "resolved_at": "2026-12-27T01:40:00Z",
        },
    )
    open_res = engine.assess(
        inc,
        service_metadata=svc,
        assessment_basis=AssessmentBasis.AT_INCIDENT_OPEN,
        assessed_at=FIXED_NOW,
    )
    curr_res = engine.assess(
        inc,
        service_metadata=svc,
        assessment_basis=AssessmentBasis.CURRENT_STATE,
        assessed_at=FIXED_NOW,
    )
    assert open_res.assessed_severity == AssessmentSeverity.CRITICAL
    assert curr_res.urgency.level == UrgencyLevel.LOW
    assert curr_res.sla.response_status == SLAStatus.MET
    assert curr_res.sla.resolution_status == SLAStatus.MET


def test_scenario_h_contradictory_evidence_and_discrepancy():
    engine = AssessmentEngine()
    svc = ServiceMetadataInput(
        service_name="docs-app",
        environment=EnvironmentLevel.DEVELOPMENT,
        criticality=ServiceCriticalityTier.TIER_3,
    )
    res = engine.assess(
        _inc(
            title="Informational event: no disruption on docs-app",
            description="No impact observed on 0 affected users, 0 affected hosts.",
            service="docs-app",
            environment="DEVELOPMENT",
            reported_severity="Critical",
        ),
        service_metadata=svc,
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity == AssessmentSeverity.INFO
    assert res.severity_discrepancy is True
    assert res.requires_human_review is True
    assert any("lower than reported" in r.lower() for r in res.review_reasons)


def test_scenario_i_unclassified_incident_still_assessed():
    engine = AssessmentEngine()
    clf = IncidentClassifier()
    inc = _inc(
        title="Unusual total outage across edge",
        description="Service unavailable with widespread customer impact on 2000 affected users. Rapidly worsening, no workaround.",
        service="edge-gw",
        environment="PRODUCTION",
    )
    clf_res = clf.classify(inc)
    res = engine.assess(inc, classification=clf_res, assessed_at=FIXED_NOW)
    assert res.assessed_severity in (AssessmentSeverity.HIGH, AssessmentSeverity.CRITICAL)
    assert res.priority != PriorityLevel.UNKNOWN


def test_scenario_j_generic_incident_returns_unknown_not_low():
    engine = AssessmentEngine()
    res = engine.assess(
        _inc(title="Something is wrong", description="Investigate please."),
        assessed_at=FIXED_NOW,
    )
    assert res.assessed_severity == AssessmentSeverity.UNKNOWN
    assert res.priority == PriorityLevel.UNKNOWN
    assert res.assessment_status == AssessmentStatus.INSUFFICIENT_EVIDENCE
    assert res.severity_confidence_level == AssessmentConfidenceLevel.NONE
    assert res.requires_human_review is True


# ---- SLA Evaluator Tests ----
def test_sla_evaluator_tracks_response_and_resolution_independently():
    pol = SLAPolicy()
    # Missing acknowledgement past response deadline -> UNKNOWN (never assumed breached!)
    inc_no_ack = _inc(
        title="Active outage",
        occurred_at="2026-12-27T03:00:00Z",  # 60m ago
    )
    bundle_no_ack = extract_assessment_evidence(
        inc_no_ack,
        classification=None,
        policy=AssessmentPolicy(),
        basis=AssessmentBasis.CURRENT_STATE,
        assessed_at=FIXED_NOW,
    )
    sla = evaluate_sla(
        priority=PriorityLevel.P1,
        bundle=bundle_no_ack,
        sla_policy=pol,
        assessed_at=FIXED_NOW,
    )
    assert sla.is_contractual is False
    assert sla.response_status == SLAStatus.UNKNOWN
    assert sla.resolution_status == SLAStatus.WITHIN_TARGET  # 240m target, 60m elapsed
    assert sla.remaining_resolution_minutes == 180.0

    # Contractual SLA with actual ack past deadline -> BREACHED; resolved within target -> MET
    inc_contract = _inc(
        title="Active outage",
        occurred_at="2026-12-27T03:00:00Z",
        status="Resolved",
        metadata={
            "acknowledged_at": "2026-12-27T03:20:00Z",  # 20m > 15m target
            "resolved_at": "2026-12-27T03:50:00Z",  # 50m <= 240m target
            "contractual_response_sla_minutes": 15,
            "contractual_resolution_sla_minutes": 240,
        },
    )
    bundle_c = extract_assessment_evidence(
        inc_contract,
        classification=None,
        policy=AssessmentPolicy(),
        basis=AssessmentBasis.CURRENT_STATE,
        assessed_at=FIXED_NOW,
    )
    sla_c = evaluate_sla(
        priority=PriorityLevel.P1,
        bundle=bundle_c,
        sla_policy=pol,
        assessed_at=FIXED_NOW,
    )
    assert sla_c.is_contractual is True
    assert sla_c.response_status == SLAStatus.BREACHED
    assert sla_c.resolution_status == SLAStatus.MET


# ---- Critical Safety Escalation & Determinism ----
def test_critical_escalation_and_determinism_with_fixed_clock():
    engine = AssessmentEngine()
    inc = _inc(
        title="Confirmed major data loss on warehouse",
        description="Irreversible data loss detected. No workaround available.",
        reported_severity="Medium",
    )
    r1 = engine.assess(inc, assessed_at=FIXED_NOW)
    r2 = engine.assess(inc, assessed_at=FIXED_NOW)
    assert r1 == r2
    assert r1.assessed_severity == AssessmentSeverity.CRITICAL
    assert r1.priority == PriorityLevel.P1
    assert any(r.rule_id == "ESC_MAJOR_DATA_LOSS" for r in r1.applied_rules)
    assert r1.requires_human_review is True
    assert r1.severity_discrepancy is True


def test_confidence_is_independent_of_classification_confidence():
    engine = AssessmentEngine()
    clf = IncidentClassifier()
    inc = _inc(
        title="Something is wrong",
        description="Please inspect.",
    )
    # Fabricate a high-confidence classification shouldn't raise assessment confidence.
    fake_clf = clf.classify(
        _inc(title="Disk full on db-01", description="No space left on device")
    )
    assert fake_clf.confidence >= 0.60
    res = engine.assess(inc, classification=fake_clf, assessed_at=FIXED_NOW)
    assert res.severity_confidence == 0.0
    assert res.priority_confidence == 0.0
