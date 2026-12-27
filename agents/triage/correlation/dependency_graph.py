"""Bounded BFS Service Dependency Graph with freshness & anchor checks (Step 1.6.1).

Edge convention:
    A -> B  means  service A DEPENDS ON service B.
Failure propagation direction is the REVERSE of dependency edges:
    If B fails, failure may propagate B -> A.
"""

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Sequence

from agents.triage.correlation.enums import FreshnessState
from agents.triage.correlation.schemas import DependencyEdge
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.temporal import parse_utc


_DISTANCE_SCORES: dict[int, float] = {
    1: 1.00,
    2: 0.70,
    3: 0.45,
}

_VERIFICATION_MULTIPLIER: dict[IdentityVerificationStatus, float] = {
    IdentityVerificationStatus.VERIFIED: 1.0,
    IdentityVerificationStatus.REPORTED: 0.85,
    IdentityVerificationStatus.INFERRED: 0.55,
    IdentityVerificationStatus.UNKNOWN: 0.40,
}

RECOGNIZED_DEPENDENCY_TYPES: frozenset[str] = frozenset(
    {
        "http_api",
        "grpc",
        "database",
        "cache",
        "messaging",
        "dns",
        "auth",
        "authentication",
        "storage",
        "network",
        "infrastructure",
        "external_service",
    }
)

_STATUS_RANK: tuple[IdentityVerificationStatus, ...] = (
    IdentityVerificationStatus.UNKNOWN,
    IdentityVerificationStatus.INFERRED,
    IdentityVerificationStatus.REPORTED,
    IdentityVerificationStatus.VERIFIED,
)


@dataclass(frozen=True)
class DependencyPathResult:
    found: bool
    hops: int | None
    path: tuple[str, ...]
    direction: str  # A_DEPENDS_ON_B | B_DEPENDS_ON_A | SHARED_DEPENDENCY | NONE
    score: float | None
    reliability: float
    weakest_edge_reliability: float
    verification_status: IdentityVerificationStatus
    freshness: FreshnessState
    stale: bool
    recognized_types: bool
    is_reliable_anchor: bool
    cycle_detected: bool
    nodes_visited: int
    edges_traversed: int
    shared_dependency: str | None = None
    explanation: str = ""


class ServiceDependencyGraph:
    """Adjacency-list dependency graph with bounded BFS, freshness states & memoization."""

    def __init__(
        self,
        edges: Sequence[DependencyEdge] = (),
        *,
        stale_days: int = 30,
        min_reliability: float = 0.60,
        reference_time: datetime | None = None,
    ) -> None:
        self._now = (reference_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
        self._stale_days = max(1, int(stale_days))
        self._min_reliability = max(0.0, min(1.0, float(min_reliability)))
        self._forward: dict[str, list[DependencyEdge]] = {}
        self._reverse: dict[str, list[DependencyEdge]] = {}
        self._edge_count = 0
        self._nodes: set[str] = set()
        self._path_cache: dict[tuple[str, str, int, int], DependencyPathResult] = {}
        self._graph_freshness = FreshnessState.UNKNOWN

        edge_freshness: list[FreshnessState] = []
        for edge in edges:
            src = edge.source_service_id.strip().lower()
            tgt = edge.target_service_id.strip().lower()
            if not src or not tgt or src == tgt:
                continue
            if not self._is_valid_period(edge):
                continue
            dep_type = (edge.dependency_type or "").strip().lower()
            normalized_edge = edge.model_copy(
                update={"source_service_id": src, "target_service_id": tgt, "dependency_type": dep_type}
            )
            self._forward.setdefault(src, []).append(normalized_edge)
            self._reverse.setdefault(tgt, []).append(normalized_edge)
            self._nodes.add(src)
            self._nodes.add(tgt)
            self._edge_count += 1
            edge_freshness.append(self._edge_freshness(normalized_edge))

        for adj in (self._forward, self._reverse):
            for key in adj:
                adj[key].sort(key=lambda e: (e.target_service_id, e.source_service_id, e.dependency_type))

        if edge_freshness:
            if any(f == FreshnessState.STALE for f in edge_freshness):
                self._graph_freshness = FreshnessState.STALE
            elif all(f == FreshnessState.FRESH for f in edge_freshness):
                self._graph_freshness = FreshnessState.FRESH
            else:
                self._graph_freshness = FreshnessState.UNKNOWN

    @property
    def is_empty(self) -> bool:
        return self._edge_count == 0

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return self._edge_count

    @property
    def overall_freshness(self) -> FreshnessState:
        return self._graph_freshness

    def _is_valid_period(self, edge: DependencyEdge) -> bool:
        if edge.valid_from:
            vf = parse_utc(edge.valid_from)
            if vf and self._now < vf:
                return False
        if edge.valid_until:
            vu = parse_utc(edge.valid_until)
            if vu and self._now > vu:
                return False
        return True

    def _edge_freshness(self, edge: DependencyEdge) -> FreshnessState:
        if not edge.last_verified_at:
            return FreshnessState.UNKNOWN
        lv = parse_utc(edge.last_verified_at)
        if lv is None:
            return FreshnessState.UNKNOWN
        age_sec = (self._now - lv).total_seconds()
        if age_sec < -3600.0:
            return FreshnessState.UNKNOWN
        if age_sec > (self._stale_days * 86400.0):
            return FreshnessState.STALE
        return FreshnessState.FRESH

    def discover_related_services(
        self,
        service: str | None,
        *,
        max_depth: int = 3,
        max_visited_nodes: int = 500,
    ) -> list[str]:
        """Discover upstream and downstream dependency services up to max_depth (multi-hop)."""
        if self.is_empty or not service:
            return []
        root = service.strip().lower()
        if root not in self._nodes:
            return []
        found: set[str] = set()
        for adjacency, is_rev in ((self._forward, False), (self._reverse, True)):
            visited: set[str] = {root}
            queue: deque[tuple[str, int]] = deque([(root, 0)])
            while queue and len(visited) < max_visited_nodes:
                curr, depth = queue.popleft()
                if depth >= max_depth:
                    continue
                for edge in adjacency.get(curr, ()):
                    nxt = edge.source_service_id if is_rev else edge.target_service_id
                    if nxt not in visited:
                        visited.add(nxt)
                        found.add(nxt)
                        queue.append((nxt, depth + 1))
        return sorted(found)

    def _bfs_path(
        self,
        start: str,
        goal: str,
        *,
        adjacency: dict[str, list[DependencyEdge]],
        reverse: bool,
        max_depth: int,
        max_visited_nodes: int,
    ) -> tuple[list[str] | None, list[DependencyEdge], bool, int, int]:
        if start not in self._nodes or goal not in self._nodes:
            return None, [], False, 0, 0

        visited: set[str] = {start}
        queue: deque[tuple[str, list[str], list[DependencyEdge]]] = deque([(start, [start], [])])
        cycle_detected = False
        nodes_visited = 0
        edges_traversed = 0

        while queue and nodes_visited < max_visited_nodes:
            curr, path, used_edges = queue.popleft()
            nodes_visited += 1
            if len(used_edges) >= max_depth:
                continue
            for edge in adjacency.get(curr, ()):
                edges_traversed += 1
                nxt = edge.source_service_id if reverse else edge.target_service_id
                if nxt == goal:
                    return [*path, nxt], [*used_edges, edge], cycle_detected, nodes_visited, edges_traversed
                if nxt in path or nxt in visited:
                    cycle_detected = True
                    continue
                visited.add(nxt)
                queue.append((nxt, [*path, nxt], [*used_edges, edge]))

        return None, [], cycle_detected, nodes_visited, edges_traversed

    def _evaluate_edges(
        self, hops: int, edges: list[DependencyEdge]
    ) -> tuple[float, float, float, IdentityVerificationStatus, FreshnessState, bool, bool, bool]:
        base = _DISTANCE_SCORES.get(hops, max(0.2, 0.45 - 0.1 * max(0, hops - 3)))
        min_rel = min((e.reliability for e in edges), default=0.0)
        states = [self._edge_freshness(e) for e in edges]
        if any(s == FreshnessState.STALE for s in states):
            freshness = FreshnessState.STALE
            fresh_mult = 0.70
        elif all(s == FreshnessState.FRESH for s in states) and states:
            freshness = FreshnessState.FRESH
            fresh_mult = 1.0
        else:
            freshness = FreshnessState.UNKNOWN
            fresh_mult = 0.80

        weakest_status = min(
            (e.verification_status for e in edges),
            key=lambda s: _STATUS_RANK.index(s),
            default=IdentityVerificationStatus.UNKNOWN,
        )
        recognized = all(e.dependency_type in RECOGNIZED_DEPENDENCY_TYPES for e in edges)
        type_mult = 1.0 if recognized else 0.50
        ver_mult = _VERIFICATION_MULTIPLIER[weakest_status]
        stale = freshness == FreshnessState.STALE

        eff_rel = round(max(0.0, min(1.0, min_rel * ver_mult * fresh_mult * type_mult)), 4)
        final_score = round(max(0.0, min(1.0, base * eff_rel)), 4)

        is_reliable_anchor = bool(
            recognized
            and weakest_status == IdentityVerificationStatus.VERIFIED
            and freshness == FreshnessState.FRESH
            and min_rel >= self._min_reliability
        )
        return final_score, eff_rel, round(min_rel, 4), weakest_status, freshness, stale, recognized, is_reliable_anchor

    def find_relationship(
        self,
        service_a: str | None,
        service_b: str | None,
        *,
        max_depth: int = 3,
        max_visited_nodes: int = 500,
    ) -> DependencyPathResult:
        """Find directed or shared dependency relationship between service_a and service_b."""
        if self.is_empty:
            return DependencyPathResult(
                found=False,
                hops=None,
                path=(),
                direction="NONE",
                score=None,
                reliability=0.0,
                weakest_edge_reliability=0.0,
                verification_status=IdentityVerificationStatus.UNKNOWN,
                freshness=FreshnessState.UNKNOWN,
                stale=False,
                recognized_types=False,
                is_reliable_anchor=False,
                cycle_detected=False,
                nodes_visited=0,
                edges_traversed=0,
                explanation="Service dependency graph is unavailable (no edges configured).",
            )
        if not service_a or not service_b:
            return DependencyPathResult(
                found=False,
                hops=None,
                path=(),
                direction="NONE",
                score=None,
                reliability=0.0,
                weakest_edge_reliability=0.0,
                verification_status=IdentityVerificationStatus.UNKNOWN,
                freshness=FreshnessState.UNKNOWN,
                stale=False,
                recognized_types=False,
                is_reliable_anchor=False,
                cycle_detected=False,
                nodes_visited=0,
                edges_traversed=0,
                explanation="Missing service identity for dependency traversal.",
            )

        a = service_a.strip().lower()
        b = service_b.strip().lower()
        if a == b:
            return DependencyPathResult(
                found=False,
                hops=0,
                path=(a,),
                direction="NONE",
                score=None,
                reliability=1.0,
                weakest_edge_reliability=1.0,
                verification_status=IdentityVerificationStatus.VERIFIED,
                freshness=FreshnessState.FRESH,
                stale=False,
                recognized_types=True,
                is_reliable_anchor=False,
                cycle_detected=False,
                nodes_visited=1,
                edges_traversed=0,
                explanation="Same service; evaluated under identity factor rather than dependency edge.",
            )

        cache_key = (a, b, max_depth, max_visited_nodes)
        cached = self._path_cache.get(cache_key)
        if cached is not None:
            return cached

        total_visited = 0
        total_edges = 0
        any_cycle = False

        path_ab, edges_ab, cyc_ab, v1, e1 = self._bfs_path(
            a, b, adjacency=self._forward, reverse=False, max_depth=max_depth, max_visited_nodes=max_visited_nodes
        )
        total_visited += v1
        total_edges += e1
        any_cycle = any_cycle or cyc_ab

        path_ba, edges_ba, cyc_ba, v2, e2 = self._bfs_path(
            b, a, adjacency=self._forward, reverse=False, max_depth=max_depth, max_visited_nodes=max_visited_nodes
        )
        total_visited += v2
        total_edges += e2
        any_cycle = any_cycle or cyc_ba

        result: DependencyPathResult | None = None
        if path_ab and (not path_ba or len(edges_ab) <= len(edges_ba)):
            score, rel, weak_rel, ver, fresh, stale, rec_types, anchor = self._evaluate_edges(len(edges_ab), edges_ab)
            result = DependencyPathResult(
                found=True,
                hops=len(edges_ab),
                path=tuple(path_ab),
                direction="A_DEPENDS_ON_B",
                score=score,
                reliability=rel,
                weakest_edge_reliability=weak_rel,
                verification_status=ver,
                freshness=fresh,
                stale=stale,
                recognized_types=rec_types,
                is_reliable_anchor=anchor,
                cycle_detected=any_cycle,
                nodes_visited=total_visited,
                edges_traversed=total_edges,
                explanation=(
                    f"'{a}' depends on '{b}' via {len(edges_ab)}-hop path ({' -> '.join(path_ab)}); "
                    f"potential failure propagation is '{b}' -> '{a}' (freshness={fresh.value})."
                ),
            )
        elif path_ba:
            score, rel, weak_rel, ver, fresh, stale, rec_types, anchor = self._evaluate_edges(len(edges_ba), edges_ba)
            result = DependencyPathResult(
                found=True,
                hops=len(edges_ba),
                path=tuple(path_ba),
                direction="B_DEPENDS_ON_A",
                score=score,
                reliability=rel,
                weakest_edge_reliability=weak_rel,
                verification_status=ver,
                freshness=fresh,
                stale=stale,
                recognized_types=rec_types,
                is_reliable_anchor=anchor,
                cycle_detected=any_cycle,
                nodes_visited=total_visited,
                edges_traversed=total_edges,
                explanation=(
                    f"'{b}' depends on '{a}' via {len(edges_ba)}-hop path ({' -> '.join(path_ba)}); "
                    f"potential failure propagation is '{a}' -> '{b}' (freshness={fresh.value})."
                ),
            )
        else:
            deps_a = {e.target_service_id: e for e in self._forward.get(a, ())}
            deps_b = {e.target_service_id: e for e in self._forward.get(b, ())}
            shared = sorted(deps_a.keys() & deps_b.keys())
            if shared:
                target = shared[0]
                score, rel, weak_rel, ver, fresh, stale, rec_types, anchor = self._evaluate_edges(
                    2, [deps_a[target], deps_b[target]]
                )
                result = DependencyPathResult(
                    found=True,
                    hops=2,
                    path=(a, target, b),
                    direction="SHARED_DEPENDENCY",
                    score=round(score * 0.85, 4),
                    reliability=rel,
                    weakest_edge_reliability=weak_rel,
                    verification_status=ver,
                    freshness=fresh,
                    stale=stale,
                    recognized_types=rec_types,
                    is_reliable_anchor=anchor,
                    cycle_detected=any_cycle,
                    nodes_visited=total_visited,
                    edges_traversed=total_edges,
                    shared_dependency=target,
                    explanation=f"Both '{a}' and '{b}' depend on shared service '{target}' (freshness={fresh.value}).",
                )

        if result is None:
            both_known = a in self._nodes and b in self._nodes
            result = DependencyPathResult(
                found=False,
                hops=None,
                path=(),
                direction="NONE",
                score=0.0 if both_known else None,
                reliability=0.90 if (both_known and self._graph_freshness == FreshnessState.FRESH) else 0.0,
                weakest_edge_reliability=0.0,
                verification_status=(
                    IdentityVerificationStatus.VERIFIED
                    if (both_known and self._graph_freshness == FreshnessState.FRESH)
                    else IdentityVerificationStatus.UNKNOWN
                ),
                freshness=self._graph_freshness if both_known else FreshnessState.UNKNOWN,
                stale=False,
                recognized_types=False,
                is_reliable_anchor=False,
                cycle_detected=any_cycle,
                nodes_visited=total_visited,
                edges_traversed=total_edges,
                explanation=(
                    f"No dependency path found between '{a}' and '{b}' within depth {max_depth}."
                ),
            )

        if len(self._path_cache) < 4096:
            self._path_cache[cache_key] = result
        return result
