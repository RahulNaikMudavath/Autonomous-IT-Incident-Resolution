"""Bounded, authorized multi-strategy candidate incident retriever (Step 1.6.1)."""

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from agents.repositories.correlation_repository import CorrelationCandidateRepository
from agents.triage.correlation.context_resolver import (
    CandidateIncidentContext,
    CorrelationContext,
    build_candidate_context,
)
from agents.triage.correlation.dependency_graph import ServiceDependencyGraph
from agents.triage.correlation.enums import CoverageStatus, SourceAvailabilityStatus
from agents.triage.correlation.schemas import RetrievalStrategyStatus
from agents.triage.correlation.topology import TopologyCorrelationAnalyzer


@dataclass(frozen=True)
class RetrievalResult:
    candidates: tuple[CandidateIncidentContext, ...]
    retrieved_count: int
    skipped_unauthorized: int
    skipped_duplicates: int
    truncated: bool
    strategies: tuple[str, ...]
    strategy_statuses: tuple[RetrievalStrategyStatus, ...]
    coverage_status: CoverageStatus
    completeness_reasons: tuple[str, ...]
    query_count: int
    repository_unavailable: bool
    warnings: tuple[str, ...]


class CorrelationCandidateRetriever:
    """Combines multi-hop dependency, shared-infra, service, resource, signature & temporal strategies."""

    def __init__(self, repository: CorrelationCandidateRepository | None = None) -> None:
        self.repository = repository if repository is not None else CorrelationCandidateRepository()

    def retrieve(
        self,
        *,
        context: CorrelationContext,
        dependency_graph: ServiceDependencyGraph,
        topology_analyzer: TopologyCorrelationAnalyzer | None = None,
        dependency_availability: SourceAvailabilityStatus = SourceAvailabilityStatus.UNKNOWN,
        topology_availability: SourceAvailabilityStatus = SourceAvailabilityStatus.UNKNOWN,
        preloaded_rows: list[dict[str, Any]] | None = None,
    ) -> RetrievalResult:
        cap = context.policy.max_candidates
        services: set[str] = set()
        dep_services: set[str] = set()
        if context.current_identity.service_identity:
            curr_svc = context.current_identity.service_identity.lower()
            services.add(curr_svc)
            # Multi-hop upstream & downstream discovery within configured graph depth!
            dep_services.update(
                dependency_graph.discover_related_services(
                    curr_svc,
                    max_depth=context.policy.max_graph_depth,
                    max_visited_nodes=context.policy.max_visited_nodes,
                )
            )

        resources: set[str] = set()
        if context.current_identity.resource_identity:
            resources.add(context.current_identity.resource_identity.lower())
        if context.current_identity.host_identity:
            resources.add(context.current_identity.host_identity.lower())

        shared_infra: set[str] = set()
        if topology_analyzer is not None and not topology_analyzer.is_empty:
            curr_entities = services | resources
            if context.current_identity.pod_identity:
                curr_entities.add(context.current_identity.pod_identity.lower())
            shared_infra.update(topology_analyzer.discover_peer_entities(curr_entities))

        error_keywords: list[str] = [
            *context.current_identity.error_codes,
        ]
        if context.current_incident.alert_name and len(context.current_incident.alert_name.strip()) >= 4:
            error_keywords.append(context.current_incident.alert_name.strip())

        # Both LOWER and UPPER occurrence-time boundaries (respecting clock skew!)
        window_start_iso: str | None = None
        window_end_iso: str | None = None
        if context.current_occurred_at is not None:
            ws = context.current_occurred_at - timedelta(minutes=context.policy.active_window_minutes)
            we = context.assessed_at + timedelta(seconds=context.policy.clock_skew_seconds)
            window_start_iso = ws.isoformat().replace("+00:00", "Z")
            window_end_iso = we.isoformat().replace("+00:00", "Z")

        repo_warning: str | None = None
        repo_unavailable = False
        raw_strategy_statuses: list[dict[str, Any]] = []
        if preloaded_rows is not None:
            raw_rows = preloaded_rows
            truncated = len(raw_rows) > cap
            query_count = 0
            raw_strategy_statuses = [
                {
                    "strategy": "in_memory_scope_filtered",
                    "status": "TRUNCATED" if truncated else ("EXECUTED" if raw_rows else "EMPTY"),
                    "count": min(len(raw_rows), cap),
                    "budget": cap,
                    "reason": None,
                }
            ]
        else:
            raw_rows, truncated, raw_strategy_statuses, query_count, repo_warning = (
                self.repository.retrieve_candidates(
                    exclude_incident_id=context.current_incident.incident_id,
                    exclude_incident_ids=sorted(context.confirmed_duplicate_ids),
                    services=sorted(services),
                    dependency_services=sorted(dep_services),
                    resources=sorted(resources),
                    shared_infra_components=sorted(shared_infra),
                    error_keywords=error_keywords,
                    authorized_scope_id=context.authorized_scope_id,
                    window_start_iso=window_start_iso,
                    window_end_iso=window_end_iso,
                    limit=cap,
                )
            )
            if repo_warning:
                repo_unavailable = True

        candidates: list[CandidateIncidentContext] = []
        seen: set[str] = {context.current_incident.incident_id}
        skipped_unauth = 0
        skipped_dups = 0

        for row in raw_rows:
            iid = str(row.get("id") or "")
            if not iid or iid in seen:
                continue
            row_scope = str(row.get("scope_id") or row.get("authorized_scope_id") or context.authorized_scope_id)
            if row_scope != context.authorized_scope_id:
                skipped_unauth += 1
                continue
            if iid in context.confirmed_duplicate_ids:
                skipped_dups += 1
                continue
            if len(candidates) >= cap:
                truncated = True
                break
            seen.add(iid)
            candidates.append(
                build_candidate_context(row, authorized_scope_id=context.authorized_scope_id)
            )

        strategy_statuses = [RetrievalStrategyStatus.model_validate(s) for s in raw_strategy_statuses]
        active_strategies = [s.strategy for s in strategy_statuses if s.status in ("EXECUTED", "TRUNCATED")]

        warnings: list[str] = []
        completeness_reasons: list[str] = []
        if repo_unavailable:
            warnings.append(repo_warning or "Candidate repository unavailable.")
            completeness_reasons.append("candidate_repository_unavailable")
        if truncated:
            warnings.append(f"Candidate retrieval reached limit ({cap}); results may be incomplete.")
            completeness_reasons.append("candidate_limit_truncated")
        if dependency_availability == SourceAvailabilityStatus.UNAVAILABLE:
            completeness_reasons.append("dependency_repository_unavailable")
        elif dependency_graph.is_empty:
            warnings.append("Service dependency graph is unavailable; dependency-based retrieval skipped.")
            completeness_reasons.append("dependency_graph_empty")
        elif dependency_availability == SourceAvailabilityStatus.PARTIAL:
            completeness_reasons.append("dependency_graph_partial")
        if topology_availability == SourceAvailabilityStatus.UNAVAILABLE:
            completeness_reasons.append("topology_repository_unavailable")
        elif topology_analyzer is None or topology_analyzer.is_empty:
            completeness_reasons.append("infrastructure_topology_empty")
        elif topology_availability == SourceAvailabilityStatus.PARTIAL:
            completeness_reasons.append("infrastructure_topology_partial")
        if context.current_occurred_at is None:
            completeness_reasons.append("missing_current_occurrence_timestamp")

        if repo_unavailable:
            coverage_status = CoverageStatus.UNAVAILABLE
        elif truncated:
            coverage_status = CoverageStatus.TRUNCATED
        elif completeness_reasons:
            coverage_status = CoverageStatus.PARTIAL
        else:
            coverage_status = CoverageStatus.COMPLETE
            completeness_reasons.append("all_applicable_sources_loaded_within_scope")

        return RetrievalResult(
            candidates=tuple(candidates),
            retrieved_count=len(candidates),
            skipped_unauthorized=skipped_unauth,
            skipped_duplicates=skipped_dups,
            truncated=truncated,
            strategies=tuple(active_strategies or [s.strategy for s in strategy_statuses[:1]]),
            strategy_statuses=tuple(strategy_statuses),
            coverage_status=coverage_status,
            completeness_reasons=tuple(completeness_reasons),
            query_count=query_count,
            repository_unavailable=repo_unavailable,
            warnings=tuple(warnings),
        )
