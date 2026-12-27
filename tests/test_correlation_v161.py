"""Targeted Step 1.6.1 tests covering every evidence quality, security, caching & retrieval fix."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from agents.repositories.correlation_repository import CorrelationCandidateRepository
from agents.repositories.dependency_repository import ServiceDependencyRepository
from agents.repositories.topology_repository import InfrastructureTopologyRepository
from agents.triage.correlation.classification_cache import (
    BoundedClassificationCache,
    content_fingerprint_for,
)
from agents.triage.correlation.dependency_graph import ServiceDependencyGraph
from agents.triage.correlation.engine import CorrelationEngine
from agents.triage.correlation.enums import (
    CorrelationDecision,
    CoverageStatus,
    FreshnessState,
    SourceAvailabilityStatus,
)
from agents.triage.correlation.evaluator import evaluate_db_retrieval, evaluate_grouping_quality
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import DependencyEdge, FactorScores, TopologyLink
from agents.triage.correlation.scorer import compute_weighted_score
from agents.triage.correlation.symptom_analyzer import SymptomCorrelationAnalyzer
from agents.triage.correlation.temporal import TemporalCorrelationAnalyzer
from agents.triage.correlation.topology import TopologyCorrelationAnalyzer
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.identity_resolver import resolve_identity
from agents.triage.normalizer import finalize_normalized_incident
from backend.app.db.migrations import rollback_correlation_indexes_migration, run_all_migrations

NOW = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)


def _ts(offset_sec: int = 0) -> str:
    return (NOW + timedelta(seconds=offset_sec)).isoformat().replace("+00:00", "Z")


def _norm(iid: str, title: str, svc: str, desc: str = "", host: str | None = None, env: str = "prod", offset: int = 0):
    return finalize_normalized_incident(
        incident_id=iid,
        source="database",
        title=title,
        description=desc or title,
        service=svc,
        host=host,
        environment=env,
        reported_severity="High",
        status="Investigating",
        occurred_at=_ts(offset),
        labels={"environment": env},
    )


def test_strict_verified_coverage_excludes_reported_and_inferred():
    scoring = compute_weighted_score(
        factor_scores=FactorScores(temporal=1.0, dependency=0.9, topology=0.8, symptom=0.7, identity=0.0, change_event=None),
        factor_verification={
            "temporal": IdentityVerificationStatus.VERIFIED,
            "dependency": IdentityVerificationStatus.REPORTED,
            "topology": IdentityVerificationStatus.INFERRED,
            "symptom": IdentityVerificationStatus.REPORTED,
            "identity": IdentityVerificationStatus.REPORTED,
        },
        policy=CorrelationPolicy(),
        has_dependency_anchor=False,
        has_topology_anchor=False,
        has_change_anchor=False,
        has_resource_symptom_anchor=False,
    )
    # Only temporal (weight 0.20) is strictly VERIFIED!
    assert scoring.breakdown.strict_verified_coverage == 0.20
    assert scoring.breakdown.verified_evidence_coverage == 0.20
    assert scoring.breakdown.evidence_coverage == 0.90
    assert scoring.breakdown.reliability_adjusted_coverage > scoring.breakdown.strict_verified_coverage


def test_unknown_freshness_low_reliability_and_unrecognized_topology_type():
    # Missing last_verified_at -> UNKNOWN freshness, never reliable anchor
    dep_unknown = ServiceDependencyGraph(
        [DependencyEdge(source_service_id="a", target_service_id="b", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at=None)],
        reference_time=NOW,
    )
    r_unk = dep_unknown.find_relationship("a", "b")
    assert r_unk.freshness == FreshnessState.UNKNOWN
    assert r_unk.is_reliable_anchor is False

    # Low reliability edge below min_reliability -> never reliable anchor
    dep_low = ServiceDependencyGraph(
        [DependencyEdge(source_service_id="a", target_service_id="b", verification_status=IdentityVerificationStatus.VERIFIED, reliability=0.40, last_verified_at=_ts(-3600))],
        min_reliability=0.60,
        reference_time=NOW,
    )
    r_low = dep_low.find_relationship("a", "b")
    assert r_low.freshness == FreshnessState.FRESH
    assert r_low.is_reliable_anchor is False

    # Unrecognized topology type gets low score and never strong anchor
    topo = TopologyCorrelationAnalyzer(
        [TopologyLink(source_resource_id="svc-1", target_resource_id="svc-2", relationship_type="guessed_magic", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at=_ts(-3600))],
        reference_time=NOW,
    )
    t_res = topo.analyze(
        resolve_identity(_norm("I1", "t", "svc-1")),
        resolve_identity(_norm("I2", "t", "svc-2")),
    )
    assert t_res.recognized_type is False
    assert t_res.is_strong_anchor is False
    assert t_res.score is not None and t_res.score <= 0.30


def test_candidate_order_permutation_invariance_and_no_inferred_contamination():
    deps = [
        DependencyEdge(source_service_id="order-svc", target_service_id="db-svc", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at=_ts(-3600)),
        DependencyEdge(source_service_id="api-svc", target_service_id="db-svc", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at=_ts(-3600)),
    ]
    c_inferred = {
        "id": "C-INF", "title": "Order timeout", "summary_text": "Timeout reaching db-svc",
        "service": "order-svc", "host": "inferred-node-x", "environment": "prod",
        "severity": "High", "status": "Investigating", "opened_at": _ts(30), "evidence_json": "{}",
    }
    c_clean = {
        "id": "C-CLEAN", "title": "API connection timeout", "summary_text": "Connection timeout reaching db-svc",
        "service": "api-svc", "environment": "prod", "severity": "High", "status": "Investigating",
        "opened_at": _ts(40), "evidence_json": '{"labels":{"environment":"prod"}}',
    }
    eng = CorrelationEngine()
    curr = _norm("CURR", "Database connection pool exhaustion", "db-svc", "PgBouncer saturated", offset=0)
    r1 = eng.correlate(curr, assessed_at=NOW + timedelta(minutes=5), _candidate_rows_override=[c_inferred, c_clean], _dependency_edges_override=deps, _topology_links_override=[])
    r2 = eng.correlate(curr, assessed_at=NOW + timedelta(minutes=5), _candidate_rows_override=[c_clean, c_inferred], _dependency_edges_override=deps, _topology_links_override=[])

    assert [(r.incident_id, r.decision, r.correlation_score, r.confidence) for r in r1.relationships] == [
        (r.incident_id, r.decision, r.correlation_score, r.confidence) for r in r2.relationships
    ]


def test_mixed_negative_and_insufficient_evidence_aggregation():
    # One outside-window negative + one close unmapped candidate -> overall must NOT hide INSUFFICIENT_EVIDENCE
    eng = CorrelationEngine()
    curr = _norm("CURR-MIX", "SSL certificate expiring", "edge-a", "TLS expires soon", offset=0)
    candidates = [
        {"id": "NEG-FAR", "title": "High CPU", "summary_text": "CPU spike", "service": "svc-far", "environment": "prod", "severity": "Low", "status": "Resolved", "opened_at": (NOW - timedelta(days=5)).isoformat().replace("+00:00", "Z"), "resolved_at": (NOW - timedelta(days=5) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")},
        {"id": "INS-CLOSE", "title": "High CPU", "summary_text": "CPU spike", "service": "svc-close", "environment": "prod", "severity": "Low", "status": "Investigating", "opened_at": _ts(20)},
    ]
    res = eng.correlate(curr, assessed_at=NOW + timedelta(minutes=5), _candidate_rows_override=candidates, _dependency_edges_override=[], _topology_links_override=[])
    decisions = {r.incident_id: r.decision for r in res.relationships}
    assert decisions["NEG-FAR"] == CorrelationDecision.NOT_CORRELATED
    assert decisions["INS-CLOSE"] == CorrelationDecision.INSUFFICIENT_EVIDENCE
    assert res.decision == CorrelationDecision.INSUFFICIENT_EVIDENCE


def test_empty_candidate_set_with_incomplete_retrieval_returns_insufficient_evidence():
    eng = CorrelationEngine()
    curr = _norm("CURR-EMPTY", "Database unavailable", "db-1", "Unreachable", offset=0)
    res = eng.correlate(curr, assessed_at=NOW + timedelta(minutes=5), _candidate_rows_override=[], _dependency_edges_override=[], _topology_links_override=[])
    assert res.candidate_summary.coverage_status == CoverageStatus.PARTIAL
    assert res.decision == CorrelationDecision.INSUFFICIENT_EVIDENCE


def test_future_timestamp_rejected_as_invalid_temporal_evidence():
    ta = TemporalCorrelationAnalyzer()
    res = ta.analyze(
        current_occurred_at=NOW,
        candidate_occurred_at=NOW + timedelta(hours=2),
        policy=CorrelationPolicy(),
        clock_now=NOW,
    )
    assert res.window_tier == "FUTURE_INVALID"
    assert res.score is None


def test_generic_symptom_overlap_capped():
    sa = SymptomCorrelationAnalyzer()
    res = sa.analyze(
        current_title="Service error timeout",
        current_description="Generic timeout error detected",
        current_category=None,
        current_subcategory=None,
        current_alert_name=None,
        candidate_title="Service error timeout",
        candidate_description="Generic error spike detected",
        candidate_category=None,
        candidate_subcategory=None,
        candidate_alert_name=None,
    )
    assert res.is_generic_only is True
    assert res.score is not None and res.score <= 0.45


def test_repository_failure_is_reported_not_silently_empty():
    class _BrokenDepRepo(ServiceDependencyRepository):
        def list_dependencies(self, **_kwargs):
            raise RuntimeError("sqlite disk failure secret=DO_NOT_LEAK")

    class _BrokenTopoRepo(InfrastructureTopologyRepository):
        def list_relationships(self, **_kwargs):
            raise RuntimeError("cmdb auth failed password=SECRET")

    eng = CorrelationEngine(dependency_repository=_BrokenDepRepo(), topology_repository=_BrokenTopoRepo())
    curr = _norm("CURR-FAIL", "Database timeout", "orders-db", "Timeout", offset=0)
    res = eng.correlate(curr, assessed_at=NOW + timedelta(minutes=5), _candidate_rows_override=[])
    assert res.dependency_availability == SourceAvailabilityStatus.UNAVAILABLE
    assert res.topology_availability == SourceAvailabilityStatus.UNAVAILABLE
    blob = str(res.model_dump())
    assert "DO_NOT_LEAK" not in blob
    assert "SECRET" not in blob


def test_classification_cache_scope_isolation_invalidation_and_concurrency():
    cache = BoundedClassificationCache(max_size=2, ttl_seconds=60)
    inc_a = _norm("INC-1", "High CPU", "svc-a")
    inc_b = _norm("INC-1", "Disk full", "svc-a")
    h_a = content_fingerprint_for(inc_a)
    h_b = content_fingerprint_for(inc_b)
    assert h_a != h_b

    from agents.triage.classification.classifier import IncidentClassifier
    clf = IncidentClassifier()
    res_a = clf.classify(inc_a)
    cache.put(authorized_scope_id="tenant-a", incident_id="INC-1", content_hash=h_a, policy_version="v1", ruleset_version="r1", taxonomy_version="t1", result=res_a)
    # Cross-scope isolation
    assert cache.get(authorized_scope_id="tenant-b", incident_id="INC-1", content_hash=h_a, policy_version="v1", ruleset_version="r1", taxonomy_version="t1") is None
    # Content change invalidation
    assert cache.get(authorized_scope_id="tenant-a", incident_id="INC-1", content_hash=h_b, policy_version="v1", ruleset_version="r1", taxonomy_version="t1") is None
    # Policy change invalidation
    assert cache.get(authorized_scope_id="tenant-a", incident_id="INC-1", content_hash=h_a, policy_version="v2", ruleset_version="r1", taxonomy_version="t1") is None
    # Hit works & concurrency is safe
    def _read(_i: int):
        return cache.get(authorized_scope_id="tenant-a", incident_id="INC-1", content_hash=h_a, policy_version="v1", ruleset_version="r1", taxonomy_version="t1")

    with ThreadPoolExecutor(max_workers=4) as pool:
        hits = list(pool.map(_read, range(8)))
    assert all(h is not None for h in hits)
    # Capacity eviction
    cache.put(authorized_scope_id="tenant-a", incident_id="INC-2", content_hash=h_a, policy_version="v1", ruleset_version="r1", taxonomy_version="t1", result=res_a)
    cache.put(authorized_scope_id="tenant-a", incident_id="INC-3", content_hash=h_a, policy_version="v1", ruleset_version="r1", taxonomy_version="t1", result=res_a)
    assert cache.stats()["size"] == 2
    assert cache.stats()["evictions"] >= 1


def test_migration_v9_idempotent_and_rollback(tmp_path: Path):
    db_file = tmp_path / "mig_v9.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        run_all_migrations(conn)
        run_all_migrations(conn)
        versions = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 9 in versions
        rollback_correlation_indexes_migration(conn)
        conn.commit()
        versions_after = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 9 not in versions_after
        run_all_migrations(conn)
        versions_re = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 9 in versions_re
    finally:
        conn.close()


def test_db_backed_retrieval_and_grouping_evaluators():
    ret = evaluate_db_retrieval()
    assert ret["retrieval_recall_at_cap"] == 1.0
    assert ret["unauthorized_leaked"] == []
    assert ret["automatic_incident_mutations"] == 0

    grp = evaluate_grouping_quality()
    assert grp["incorrect_merges"] == 0
    assert grp["pairwise_precision"] >= 0.90
