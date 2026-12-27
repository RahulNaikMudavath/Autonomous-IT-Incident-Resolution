"""Unit tests for Step 1.6 correlation schemas, analyzers, scoring, grouping, cascade & RCA."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from agents.triage.correlation import (
    CascadingFailureDetector,
    ChangeEvent,
    ChangeEventCorrelationAnalyzer,
    CorrelationDecision,
    CorrelationEngine,
    CorrelationPolicy,
    CorrelationWeights,
    DependencyEdge,
    FactorScores,
    IncidentGroupingEngine,
    RelationshipDirection,
    RelationshipType,
    RootCauseCandidateRanker,
    SymptomCorrelationAnalyzer,
    TemporalCorrelationAnalyzer,
    TopologyCorrelationAnalyzer,
    TopologyLink,
    compute_correlation_confidence,
    compute_weighted_score,
)
from agents.triage.deduplication.enums import DeduplicationDecision, IdentityVerificationStatus
from agents.triage.deduplication.schemas import DeduplicationResult
from agents.triage.normalizer import finalize_normalized_incident

FIXED_NOW = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _ts(minutes: float = 0, seconds: float = 0) -> str:
    return (FIXED_NOW + timedelta(minutes=minutes, seconds=seconds)).isoformat().replace("+00:00", "Z")


def _load_topo():
    raw = json.loads((FIXTURES / "correlation_topology_fixtures.json").read_text(encoding="utf-8"))
    deps = [DependencyEdge.model_validate(e) for e in raw["dependencies"]]
    topo = [TopologyLink.model_validate(l) for l in raw["topology"]]
    return deps, topo


def _row(iid, title, desc, svc, *, host=None, env="prod", sev="High", status="Investigating", m=0, s=0, scope="default", resolved_at=None):
    return {
        "id": iid,
        "title": title,
        "summary_text": desc,
        "service": svc,
        "host": host,
        "environment": env,
        "severity": sev,
        "status": status,
        "opened_at": _ts(m, s),
        "resolved_at": resolved_at,
        "scope_id": scope,
        "evidence_json": json.dumps({"labels": {"environment": env}, "host": host} if host else {"labels": {"environment": env}}),
    }


def test_policy_validation_rejects_bad_weights_and_thresholds():
    with pytest.raises(ValidationError):
        CorrelationWeights(temporal=0.50, dependency=0.50, topology=0.20, symptom=0.0, identity=0.0, change_event=0.0)
    with pytest.raises(ValidationError):
        CorrelationPolicy(strong_threshold=0.50, possible_threshold=0.70)
    with pytest.raises(ValidationError):
        CorrelationPolicy(strong_window_minutes=60, window_minutes=30)
    with pytest.raises(ValidationError):
        CorrelationPolicy(high_confidence=0.60, medium_confidence=0.80)


def test_temporal_analyzer_windows_clock_skew_and_missing():
    analyzer = TemporalCorrelationAnalyzer()
    policy = CorrelationPolicy()

    sim = analyzer.analyze(
        current_occurred_at=FIXED_NOW,
        candidate_occurred_at=FIXED_NOW + timedelta(seconds=60),
        policy=policy,
        clock_now=FIXED_NOW + timedelta(minutes=10),
    )
    assert sim.precedence == "SIMULTANEOUS"
    assert sim.window_tier == "STRONG"
    assert sim.score == 1.0

    missing = analyzer.analyze(
        current_occurred_at=None,
        candidate_occurred_at=FIXED_NOW,
        policy=policy,
    )
    assert missing.score is None
    assert missing.window_tier == "UNKNOWN"

    far = analyzer.analyze(
        current_occurred_at=FIXED_NOW,
        candidate_occurred_at=FIXED_NOW + timedelta(hours=48),
        policy=policy,
        current_resolved_at=FIXED_NOW + timedelta(hours=1),
        candidate_resolved_at=FIXED_NOW + timedelta(hours=49),
        clock_now=FIXED_NOW + timedelta(hours=50),
    )
    assert far.window_tier == "OUTSIDE"
    assert far.score == 0.0


def test_scenario_a_database_cascading_failure_and_direction():
    deps, topo = _load_topo()
    engine = CorrelationEngine()
    norm = finalize_normalized_incident(
        incident_id="INC-A-DB",
        source="database",
        title="Database connection pool exhaustion",
        description="PgBouncer no more connections allowed",
        service="orders-db",
        environment="prod",
        reported_severity="Critical",
        status="Investigating",
        occurred_at=_ts(0),
        labels={"environment": "prod"},
    )
    candidates = [
        _row("INC-A-ORD", "Order service connection timeout", "Connection timeout reaching orders-db", "order-service", m=1, s=30),
        _row("INC-A-GW", "HTTP 502 Bad Gateway spike", "Gateway 502 errors on order routes", "api-gateway", m=2, s=30),
        _row("INC-A-FE", "Frontend service unavailable", "Service unavailable for checkout users", "frontend-web", m=3, s=0),
    ]
    res = engine.correlate(
        norm,
        assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=candidates,
        _dependency_edges_override=deps,
        _topology_links_override=topo,
    )
    assert res.decision == CorrelationDecision.CORRELATED
    assert "INC-A-ORD" in res.related_incident_ids
    assert res.cascade_analysis.potential_cascade_detected is True
    assert res.root_cause_candidates
    assert res.root_cause_candidates[0].candidate_id == "INC-A-DB"
    assert res.correlation_group is not None
    assert "INC-A-DB" in res.correlation_group.members
    # Check deterministic repeat
    res2 = engine.correlate(
        norm,
        assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=candidates,
        _dependency_edges_override=deps,
        _topology_links_override=topo,
    )
    assert res.model_dump() == res2.model_dump()


def test_scenario_b_kubernetes_shared_node_topology():
    deps, topo = _load_topo()
    engine = CorrelationEngine()
    norm = finalize_normalized_incident(
        incident_id="INC-B-PAY",
        source="database",
        title="Payment pod eviction",
        description="Pod evicted due to node memory pressure",
        service="payment-pod",
        host="k8s-node-07",
        environment="prod",
        reported_severity="High",
        status="Investigating",
        occurred_at=_ts(0),
        labels={"environment": "prod"},
    )
    candidates = [
        _row("INC-B-AUTH", "Auth pod restart loop", "Container restart on node", "auth-pod", host="k8s-node-07", m=1),
    ]
    res = engine.correlate(
        norm,
        assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=candidates,
        _dependency_edges_override=deps,
        _topology_links_override=topo,
    )
    assert res.relationships
    rel = res.relationships[0]
    assert RelationshipType.SHARED_INFRASTRUCTURE in rel.relationship_types
    assert "k8s-node-07" in rel.shared_components
    assert any(c.candidate_id == "k8s-node-07" and c.candidate_type == "RESOURCE" for c in res.root_cause_candidates)


def test_scenario_f_g_h_i_m_n_q_r():
    deps, topo = _load_topo()
    engine = CorrelationEngine()

    # Scenario F: unrelated simultaneous incidents WITHOUT mapped deps/topo -> INSUFFICIENT_EVIDENCE
    # (Missing topology must NOT automatically prove two incidents are unrelated.)
    cert = finalize_normalized_incident(
        incident_id="INC-F-CERT", source="database", title="SSL certificate expiring",
        description="TLS cert expires in 5 days", service="edge-ingress", environment="prod",
        reported_severity="Medium", status="Investigating", occurred_at=_ts(0), labels={"environment": "prod"},
    )
    f_res = engine.correlate(
        cert, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-F-CPU", "High CPU utilization", "CPU usage 95%", "batch-worker", m=0, s=30)],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert f_res.decision == CorrelationDecision.INSUFFICIENT_EVIDENCE
    assert f_res.related_incident_ids == []

    # Scenario F2: unrelated simultaneous incidents WITH both mapped in fresh graph -> NOT_CORRELATED
    f2_res = engine.correlate(
        cert, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-F-CPU-2", "High CPU utilization", "CPU usage 95%", "batch-worker", m=0, s=30)],
        _dependency_edges_override=[
            *deps,
            DependencyEdge(source_service_id="edge-ingress", target_service_id="ingress-lb", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
            DependencyEdge(source_service_id="batch-worker", target_service_id="batch-queue", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
        ],
        _topology_links_override=[
            *topo,
            TopologyLink(source_resource_id="edge-ingress", target_resource_id="ingress-lb", relationship_type="behind_load_balancer", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
            TopologyLink(source_resource_id="batch-worker", target_resource_id="batch-queue", relationship_type="uses_broker", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
        ],
    )
    assert f2_res.decision == CorrelationDecision.NOT_CORRELATED
    assert f2_res.related_incident_ids == []

    # Scenario G: different environments without shared dependency -> rejected
    prod_db = finalize_normalized_incident(
        incident_id="INC-G-PROD", source="database", title="Database unavailable",
        description="Connection failed", service="billing-db", environment="prod",
        reported_severity="Critical", status="Investigating", occurred_at=_ts(0), labels={"environment": "prod"},
    )
    g_res = engine.correlate(
        prod_db, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-G-DEV", "Application timeout", "Timeout hitting DB", "billing-app", env="dev", m=0, s=30)],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert g_res.related_incident_ids == []
    assert any(r.reason_code == "CROSS_ENVIRONMENT_NO_SHARED_LINK" for r in g_res.rejected_candidates)

    # Scenario H: shared verified change event
    chg = ChangeEvent(
        change_event_id="CHG-2026-42", change_type="deployment", affected_resource_id="order-service",
        scope_id="default", environment="prod", occurred_at=_ts(-5),
        verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0,
    )
    ord_inc = finalize_normalized_incident(
        incident_id="INC-H-1", source="database", title="Order service HTTP 500 spike",
        description="Elevated 500 errors after rollout", service="order-service", environment="prod",
        reported_severity="High", status="Investigating", occurred_at=_ts(0), labels={"environment": "prod"},
    )
    h_res = engine.correlate(
        ord_inc, assessed_at=FIXED_NOW + timedelta(minutes=10),
        _candidate_rows_override=[_row("INC-H-2", "Order service latency spike", "Elevated latency after rollout", "order-service", m=2)],
        _dependency_edges_override=deps, _topology_links_override=topo, _change_events_override=[chg],
    )
    assert RelationshipType.COMMON_CHANGE_EVENT in h_res.relationships[0].relationship_types
    assert "CHG-2026-42" in h_res.relationships[0].change_event_ids

    # Scenario I: missing topology discloses limitation and never fabricates strong anchor
    i_res = engine.correlate(
        prod_db, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-I-2", "Order timeout", "Timeout connecting to database", "orders-app", m=1)],
        _dependency_edges_override=[], _topology_links_override=[],
    )
    assert "service_dependency_graph" in i_res.missing_fields
    assert "infrastructure_topology" in i_res.missing_fields
    assert i_res.decision != CorrelationDecision.CORRELATED

    # Scenario M: delayed alert arrival (upstream occurred earlier than downstream)
    m_curr = finalize_normalized_incident(
        incident_id="INC-M-ORD", source="database", title="Order timeout",
        description="Connection timeout", service="order-service", environment="prod",
        reported_severity="High", status="Investigating", occurred_at=_ts(5), labels={"environment": "prod"},
    )
    m_res = engine.correlate(
        m_curr, assessed_at=FIXED_NOW + timedelta(minutes=10),
        _candidate_rows_override=[_row("INC-M-DB", "Database pool exhaustion", "No more connections allowed", "orders-db", m=2)],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert m_res.relationships[0].direction == RelationshipDirection.CANDIDATE_TO_CURRENT
    assert m_res.relationships[0].temporal_difference_seconds == -180.0

    # Scenario N: resolved historical incident remains eligible
    n_res = engine.correlate(
        m_curr, assessed_at=FIXED_NOW + timedelta(minutes=20),
        _candidate_rows_override=[
            _row("INC-N-DB", "Database pool exhaustion", "No more connections allowed", "orders-db", m=2, status="Resolved", resolved_at=_ts(10))
        ],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert n_res.relationships and n_res.relationships[0].incident_id == "INC-N-DB"

    # Scenario Q: stale topology/dependency lowers confidence & avoids definitive CORRELATED
    stale_curr = finalize_normalized_incident(
        incident_id="INC-Q-1", source="database", title="Client timeout",
        description="Connection timeout", service="stale-client", environment="prod",
        reported_severity="High", status="Investigating", occurred_at=_ts(0), labels={"environment": "prod"},
    )
    q_res = engine.correlate(
        stale_curr, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-Q-2", "Backend unavailable", "Service unavailable", "stale-backend", m=-1)],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert q_res.decision != CorrelationDecision.CORRELATED
    assert any("stale" in w.lower() for w in q_res.warnings)

    # Scenario R: unknown classification still eligible for correlation
    unk = finalize_normalized_incident(
        incident_id="INC-R-1", source="database", title="Unexpected anomaly alpha",
        description="Generic unexplained anomaly", service="order-service", environment="prod",
        reported_severity="Medium", status="Investigating", occurred_at=_ts(1), labels={"environment": "prod"},
    )
    r_res = engine.correlate(
        unk, classification=None, assessed_at=FIXED_NOW + timedelta(minutes=5),
        _candidate_rows_override=[_row("INC-R-2", "Unexpected anomaly beta", "Generic unexplained anomaly", "orders-db", m=0)],
        _dependency_edges_override=deps, _topology_links_override=topo,
    )
    assert r_res.relationships and r_res.relationships[0].dependency_path == ["order-service", "orders-db"]


def test_disabled_correlation_and_missing_evidence_scoring():
    engine = CorrelationEngine()
    norm = finalize_normalized_incident(
        incident_id="INC-DIS", source="database", title="Test", description="Test",
        service="svc", occurred_at=_ts(0),
    )
    res = engine.correlate(norm, policy_override=CorrelationPolicy(enabled=False))
    assert res.decision == CorrelationDecision.DISABLED
    assert res.correlation_score is None
    assert res.confidence == 0.0

    # Single available factor must NOT normalize into a definitive strong score
    scoring = compute_weighted_score(
        factor_scores=FactorScores(temporal=1.0, dependency=None, topology=None, symptom=None, identity=None, change_event=None),
        factor_verification={"temporal": IdentityVerificationStatus.VERIFIED},
        policy=CorrelationPolicy(),
        has_dependency_anchor=False,
        has_topology_anchor=False,
        has_change_anchor=False,
        has_resource_symptom_anchor=False,
    )
    assert scoring.score < 0.80
    assert scoring.breakdown.missing_weight == 0.80

    conf, level, bd = compute_correlation_confidence(
        decision=CorrelationDecision.CORRELATED,
        evidence_coverage=0.80,
        evidence_reliability=0.90,
        relationship_consistency=0.90,
        temporal_consistency=0.90,
        retrieval_completeness=0.55,
        topology_stale=True,
        has_inferred_identity=True,
        has_contradiction=True,
        policy=CorrelationPolicy(),
    )
    assert 0.0 < conf < 0.85
    assert bd.basis == "POSITIVE_SUPPORT"
    assert bd.penalties_applied
    assert 0.0 <= conf < 0.65
    assert level.value in ("LOW", "MEDIUM")
