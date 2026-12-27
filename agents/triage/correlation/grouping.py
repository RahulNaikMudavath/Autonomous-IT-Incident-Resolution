"""Coherent, weak-bridge-resistant incident grouping engine (Step 1.6)."""

from collections import deque
import hashlib

from agents.triage.correlation.enums import CorrelationDecision
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import (
    CorrelationGroup,
    IncidentGraphEdge,
)


class IncidentGroupingEngine:
    """Forms deterministic bounded correlation groups from qualifying edges only.

    Weak transitive bridges (edges below strong_threshold or missing
    reliable anchors / coverage) are excluded so unrelated outages are never
    merged into one oversized group.
    """

    def build_group(
        self,
        *,
        current_incident_id: str,
        edges: list[IncidentGraphEdge],
        incident_services: dict[str, str | None],
        incident_timestamps: dict[str, str | None],
        shared_resources: list[str],
        root_cause_candidate_ids: list[str],
        policy: CorrelationPolicy,
    ) -> tuple[CorrelationGroup | None, bool]:
        """Return (group_or_None, is_large_group)."""
        qualifying = [
            e
            for e in edges
            if e.correlation_score >= policy.strong_threshold
            and e.evidence_coverage >= policy.min_evidence_coverage
            and e.source_incident_id != e.target_incident_id
        ]
        if not qualifying:
            return None, False

        adj: dict[str, list[IncidentGraphEdge]] = {}
        for edge in qualifying:
            adj.setdefault(edge.source_incident_id, []).append(edge)
            adj.setdefault(edge.target_incident_id, []).append(edge)

        # Bounded BFS from current_incident_id up to max_group_depth & max_group_size
        visited: set[str] = {current_incident_id}
        queue: deque[tuple[str, int]] = deque([(current_incident_id, 0)])
        group_edges: list[IncidentGraphEdge] = []
        seen_edge_ids: set[str] = set()

        while queue and len(visited) < policy.max_group_size:
            node, depth = queue.popleft()
            if depth >= policy.max_group_depth:
                continue
            for edge in sorted(adj.get(node, ()), key=lambda e: (-e.correlation_score, e.edge_id)):
                other = (
                    edge.target_incident_id
                    if edge.source_incident_id == node
                    else edge.source_incident_id
                )
                if other not in visited:
                    if len(visited) >= policy.max_group_size:
                        break
                    visited.add(other)
                    queue.append((other, depth + 1))
                if edge.edge_id not in seen_edge_ids and edge.source_incident_id in visited and edge.target_incident_id in visited:
                    seen_edge_ids.add(edge.edge_id)
                    group_edges.append(edge)

        if len(visited) < 2:
            return None, False

        members = sorted(visited)
        coherence = round(
            sum(e.correlation_score for e in group_edges) / max(1, len(group_edges)), 4
        )
        group_conf = round(
            sum(e.confidence for e in group_edges) / max(1, len(group_edges)), 4
        )
        services = sorted(
            {
                s
                for mid in members
                for s in (incident_services.get(mid),)
                if s
            }
        )
        timeline = sorted(
            [{"incident_id": mid, "occurred_at": incident_timestamps.get(mid)} for mid in members],
            key=lambda item: (item["occurred_at"] or "9999", item["incident_id"] or ""),
        )
        rep_id = root_cause_candidate_ids[0] if root_cause_candidate_ids else timeline[0]["incident_id"] or current_incident_id
        sig_payload = f"{policy.policy_version}|{'|'.join(members)}"
        group_id = f"GRP-{hashlib.sha256(sig_payload.encode('utf-8')).hexdigest()[:12]}"
        is_large = len(members) >= policy.large_group_review_threshold

        return (
            CorrelationGroup(
                group_id=group_id,
                members=members,
                representative_incident_id=rep_id,
                edges=sorted(group_edges, key=lambda e: e.edge_id),
                confidence=group_conf,
                coherence_score=coherence,
                shared_services=services,
                shared_resources=sorted(set(shared_resources)),
                timeline=timeline,
                root_cause_candidate_ids=list(root_cause_candidate_ids),
                requires_human_review=True,
            ),
            is_large,
        )
