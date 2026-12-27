"""Graph traversal, cycle detection, weak-bridge grouping, and truncation tests (Step 1.6)."""

from datetime import datetime, timedelta, timezone

from agents.triage.correlation.dependency_graph import ServiceDependencyGraph
from agents.triage.correlation.grouping import IncidentGroupingEngine
from agents.triage.correlation.enums import RelationshipDirection, RelationshipType
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import DependencyEdge, IncidentGraphEdge
from agents.triage.deduplication.enums import IdentityVerificationStatus

NOW = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)


def test_dependency_graph_hops_reverse_propagation_and_shared_dep():
    edges = [
        DependencyEdge(source_service_id="frontend", target_service_id="api", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
        DependencyEdge(source_service_id="api", target_service_id="orders", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
        DependencyEdge(source_service_id="orders", target_service_id="db", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
        DependencyEdge(source_service_id="billing", target_service_id="db", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0, last_verified_at="2026-12-26T00:00:00Z"),
    ]
    graph = ServiceDependencyGraph(edges, reference_time=NOW)

    direct = graph.find_relationship("orders", "db")
    assert direct.found and direct.hops == 1 and direct.score == 1.0
    assert direct.direction == "A_DEPENDS_ON_B"
    assert "orders -> db" in direct.explanation

    two_hop = graph.find_relationship("api", "db")
    assert two_hop.found and two_hop.hops == 2 and two_hop.score == 0.70

    three_hop = graph.find_relationship("frontend", "db")
    assert three_hop.found and three_hop.hops == 3 and three_hop.score == 0.45

    shared = graph.find_relationship("orders", "billing")
    assert shared.found and shared.direction == "SHARED_DEPENDENCY"
    assert shared.shared_dependency == "db"


def test_scenario_l_cyclic_dependency_graph_terminates_cleanly():
    edges = [
        DependencyEdge(source_service_id="svc-a", target_service_id="svc-b", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0),
        DependencyEdge(source_service_id="svc-b", target_service_id="svc-c", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0),
        DependencyEdge(source_service_id="svc-c", target_service_id="svc-a", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0),
        DependencyEdge(source_service_id="svc-d", target_service_id="svc-e", verification_status=IdentityVerificationStatus.VERIFIED, reliability=1.0),
    ]
    graph = ServiceDependencyGraph(edges, reference_time=NOW)
    res = graph.find_relationship("svc-a", "svc-d", max_depth=3, max_visited_nodes=50)
    assert res.found is False
    assert res.cycle_detected is True
    assert res.nodes_visited <= 50


def test_scenario_p_weak_bridge_does_not_merge_unrelated_groups():
    policy = CorrelationPolicy(strong_threshold=0.80, min_evidence_coverage=0.60)
    grouping = IncidentGroupingEngine()
    now_iso = NOW.isoformat().replace("+00:00", "Z")

    def _edge(eid, a, b, score):
        return IncidentGraphEdge(
            edge_id=eid, source_incident_id=a, target_incident_id=b,
            relationship_types=[RelationshipType.SERVICE_DEPENDENCY],
            direction=RelationshipDirection.SYMMETRIC,
            correlation_score=score, confidence=score, evidence_coverage=0.80,
            policy_version="1.0.0", assessed_at=now_iso,
        )

    edges = [
        _edge("E1", "INC-A1", "INC-A2", 0.90),
        _edge("E2", "INC-A2", "INC-BRIDGE", 0.45),  # weak bridge!
        _edge("E3", "INC-BRIDGE", "INC-B1", 0.45),  # weak bridge!
        _edge("E4", "INC-B1", "INC-B2", 0.92),
    ]
    group, _ = grouping.build_group(
        current_incident_id="INC-A1",
        edges=edges,
        incident_services={"INC-A1": "s1", "INC-A2": "s2", "INC-B1": "s3", "INC-B2": "s4"},
        incident_timestamps={k: now_iso for k in ("INC-A1", "INC-A2", "INC-BRIDGE", "INC-B1", "INC-B2")},
        shared_resources=[],
        root_cause_candidate_ids=["INC-A1"],
        policy=policy,
    )
    assert group is not None
    assert group.members == ["INC-A1", "INC-A2"]
    assert "INC-B1" not in group.members
    assert "INC-BRIDGE" not in group.members
