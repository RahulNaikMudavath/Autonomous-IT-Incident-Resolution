"""Deterministic, explainable, evidence-aware Incident Correlation Engine (Step 1.6.1)."""

from datetime import datetime, timezone
import hashlib
import time
from typing import Any, Sequence

from agents.repositories.correlation_repository import CorrelationCandidateRepository
from agents.repositories.dependency_repository import (
    RepositoryLoadResult,
    ServiceDependencyRepository,
)
from agents.repositories.topology_repository import InfrastructureTopologyRepository
from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.classifier import IncidentClassifier
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.classification.taxonomy import TAXONOMY_VERSION
from agents.triage.correlation.candidate_retriever import CorrelationCandidateRetriever
from agents.triage.correlation.cascade_detector import CascadingFailureDetector
from agents.triage.correlation.change_event_analyzer import (
    ChangeEventCorrelationAnalyzer,
    ChangeEventProvider,
    EmptyChangeEventProvider,
)
from agents.triage.correlation.classification_cache import (
    BoundedClassificationCache,
    content_fingerprint_for,
)
from agents.triage.correlation.compatibility import CorrelationCompatibilityValidator
from agents.triage.correlation.confidence import (
    compute_correlation_confidence,
    confidence_level_for,
)
from agents.triage.correlation.context_resolver import CorrelationContextResolver
from agents.triage.correlation.dependency_graph import ServiceDependencyGraph
from agents.triage.correlation.enums import (
    CorrelationConfidenceLevel,
    CorrelationDecision,
    CoverageStatus,
    FreshnessState,
    RelationshipDirection,
    RelationshipType,
    ReviewReasonCode,
    SourceAvailabilityStatus,
)
from agents.triage.correlation.explanations import (
    build_overall_explanation,
    build_pair_explanation,
)
from agents.triage.correlation.grouping import IncidentGroupingEngine
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.root_cause_ranker import RootCauseCandidateRanker
from agents.triage.correlation.schemas import (
    CandidateRetrievalSummary,
    ChangeEvent,
    CorrelationEvidence,
    CorrelationResult,
    DependencyEdge,
    FactorScores,
    IncidentGraphEdge,
    RejectedCandidateDiagnostic,
    RelationshipRecommendation,
    TopologyLink,
)
from agents.triage.correlation.scorer import compute_weighted_score
from agents.triage.correlation.symptom_analyzer import SymptomCorrelationAnalyzer
from agents.triage.correlation.temporal import TemporalCorrelationAnalyzer
from agents.triage.correlation.topology import TopologyCorrelationAnalyzer
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.deduplication.schemas import DeduplicationResult
from agents.triage.schemas import NormalizedIncident


def _utc_now_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_edge_id(
    id_a: str,
    id_b: str,
    direction: RelationshipDirection,
    policy_version: str,
) -> str:
    if direction == RelationshipDirection.SYMMETRIC:
        left, right = sorted((id_a, id_b))
    elif direction == RelationshipDirection.CANDIDATE_TO_CURRENT:
        left, right = id_b, id_a
    else:
        left, right = id_a, id_b
    raw = f"{policy_version}|{left}|{right}|{direction.value}"
    return f"CORR-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _entity_set(identity) -> set[str]:
    return {
        e.strip().lower()
        for e in (identity.service_identity, identity.resource_identity, identity.host_identity, identity.pod_identity)
        if e and e.strip()
    }


def _classification_symptom_hint(
    clf: ClassificationResult,
) -> tuple[str | None, str | None, bool]:
    """Extract (category, subcategory, is_tentative) strictly for symptom compatibility."""
    if clf.category.value != "UNKNOWN":
        return clf.category.value, clf.subcategory.value, False
    cands = clf.candidate_classifications
    if not cands:
        return None, None, False
    top = cands[0]
    if top.category.value == "UNKNOWN" or top.score < 0.20:
        return None, None, False
    if len(cands) >= 2 and (top.score - cands[1].score) < 0.10:
        return None, None, False
    return top.category.value, top.subcategory.value, True


def _dependency_edges_from_rows(rows: Sequence[dict[str, Any]]) -> list[DependencyEdge]:
    edges: list[DependencyEdge] = []
    for r in rows:
        try:
            ver = IdentityVerificationStatus(str(r.get("verification_status") or "REPORTED").upper())
        except ValueError:
            ver = IdentityVerificationStatus.UNKNOWN
        edges.append(
            DependencyEdge(
                source_service_id=str(r["source_service_id"]),
                target_service_id=str(r["target_service_id"]),
                dependency_type=str(r.get("dependency_type") or "http_api"),
                criticality=str(r.get("criticality") or "medium"),
                scope_id=str(r.get("scope_id") or "default"),
                environment=r.get("environment"),
                verification_status=ver,
                reliability=float(r.get("reliability", 0.8)),
                evidence_source=str(r.get("evidence_source") or "configuration"),
                valid_from=r.get("valid_from"),
                valid_until=r.get("valid_until"),
                last_verified_at=r.get("last_verified_at"),
            )
        )
    return edges


def _topology_links_from_rows(rows: Sequence[dict[str, Any]]) -> list[TopologyLink]:
    links: list[TopologyLink] = []
    for r in rows:
        try:
            ver = IdentityVerificationStatus(str(r.get("verification_status") or "REPORTED").upper())
        except ValueError:
            ver = IdentityVerificationStatus.UNKNOWN
        links.append(
            TopologyLink(
                source_resource_id=str(r["source_resource_id"]),
                target_resource_id=str(r["target_resource_id"]),
                relationship_type=str(r.get("relationship_type") or "runs_on"),
                scope_id=str(r.get("scope_id") or "default"),
                environment=r.get("environment"),
                verification_status=ver,
                reliability=float(r.get("reliability", 0.8)),
                evidence_source=str(r.get("evidence_source") or "topology"),
                last_verified_at=r.get("last_verified_at"),
            )
        )
    return links


def _combine_freshness(*states: FreshnessState) -> FreshnessState:
    active = [s for s in states if s is not None]
    if not active:
        return FreshnessState.UNKNOWN
    if any(s == FreshnessState.STALE for s in active):
        return FreshnessState.STALE
    if all(s == FreshnessState.FRESH for s in active):
        return FreshnessState.FRESH
    return FreshnessState.UNKNOWN


def _completeness_score(status: CoverageStatus) -> float:
    return {
        CoverageStatus.COMPLETE: 1.0,
        CoverageStatus.PARTIAL: 0.60,
        CoverageStatus.TRUNCATED: 0.55,
        CoverageStatus.UNAVAILABLE: 0.25,
    }.get(status, 0.50)


class CorrelationEngine:
    """Orchestrates deterministic, read-only, evidence-aware incident correlation."""

    def __init__(
        self,
        *,
        policy: CorrelationPolicy | None = None,
        candidate_repository: CorrelationCandidateRepository | None = None,
        dependency_repository: ServiceDependencyRepository | None = None,
        topology_repository: InfrastructureTopologyRepository | None = None,
        change_event_provider: ChangeEventProvider | None = None,
        classifier: IncidentClassifier | None = None,
        classification_cache: BoundedClassificationCache | None = None,
    ) -> None:
        self.policy = policy if policy is not None else CorrelationPolicy()
        self.context_resolver = CorrelationContextResolver()
        self.candidate_repository = (
            candidate_repository if candidate_repository is not None else CorrelationCandidateRepository()
        )
        self.candidate_retriever = CorrelationCandidateRetriever(self.candidate_repository)
        self.dependency_repository = (
            dependency_repository if dependency_repository is not None else ServiceDependencyRepository()
        )
        self.topology_repository = (
            topology_repository if topology_repository is not None else InfrastructureTopologyRepository()
        )
        self.change_event_provider = (
            change_event_provider if change_event_provider is not None else EmptyChangeEventProvider()
        )
        self.temporal_analyzer = TemporalCorrelationAnalyzer()
        self.symptom_analyzer = SymptomCorrelationAnalyzer()
        self.compatibility_validator = CorrelationCompatibilityValidator()
        self.cascade_detector = CascadingFailureDetector()
        self.grouping_engine = IncidentGroupingEngine()
        self.root_cause_ranker = RootCauseCandidateRanker()
        self._classifier = classifier if classifier is not None else IncidentClassifier()
        self.classification_cache = (
            classification_cache
            if classification_cache is not None
            else BoundedClassificationCache(
                max_size=self.policy.classification_cache_size,
                ttl_seconds=self.policy.classification_cache_ttl_seconds,
            )
        )

    def _load_dependencies(self, scope_id: str) -> tuple[list[DependencyEdge], SourceAvailabilityStatus, str | None]:
        res: RepositoryLoadResult = self.dependency_repository.load_dependencies_status(scope_id=scope_id)
        if res.availability == SourceAvailabilityStatus.UNAVAILABLE:
            return [], res.availability, res.warning
        return _dependency_edges_from_rows(res.rows), res.availability, res.warning

    def _load_topology(self, scope_id: str) -> tuple[list[TopologyLink], SourceAvailabilityStatus, str | None]:
        res: RepositoryLoadResult = self.topology_repository.load_relationships_status(scope_id=scope_id)
        if res.availability == SourceAvailabilityStatus.UNAVAILABLE:
            return [], res.availability, res.warning
        return _topology_links_from_rows(res.rows), res.availability, res.warning

    def _classify_cached(
        self,
        incident: NormalizedIncident,
        *,
        authorized_scope_id: str,
        policy: CorrelationPolicy,
    ) -> tuple[ClassificationResult, bool]:
        """Classify using bounded, scope-isolated, content-fingerprinted LRU+TTL cache."""
        clf_policy_ver = f"{self._classifier.policy.min_confidence}:{self._classifier.policy.high_confidence}:{self._classifier.policy.min_margin}"
        ruleset_ver = self._classifier.registry.ruleset_version
        content_hash = content_fingerprint_for(incident)

        cached = self.classification_cache.get(
            authorized_scope_id=authorized_scope_id,
            incident_id=incident.incident_id,
            content_hash=content_hash,
            policy_version=clf_policy_ver,
            ruleset_version=ruleset_ver,
            taxonomy_version=TAXONOMY_VERSION,
        )
        if cached is not None:
            return cached, True

        clf_res = self._classifier.classify(incident)
        if policy.classification_cache_size > 0 and clf_res.classification_status != "DISABLED":
            self.classification_cache.put(
                authorized_scope_id=authorized_scope_id,
                incident_id=incident.incident_id,
                content_hash=content_hash,
                policy_version=clf_policy_ver,
                ruleset_version=ruleset_ver,
                taxonomy_version=TAXONOMY_VERSION,
                result=clf_res,
            )
        return clf_res, False

    def correlate(
        self,
        normalized_incident: NormalizedIncident,
        *,
        classification: ClassificationResult | None = None,
        assessment: SeverityPriorityAssessment | None = None,
        deduplication: DeduplicationResult | None = None,
        authorized_scope_id: str = "default",
        policy_override: CorrelationPolicy | None = None,
        assessed_at: datetime | None = None,
        # Internal-only overrides for isolated unit tests & evaluator benchmarks
        _candidate_rows_override: list[dict[str, Any]] | None = None,
        _dependency_edges_override: Sequence[DependencyEdge] | None = None,
        _topology_links_override: Sequence[TopologyLink] | None = None,
        _change_events_override: Sequence[ChangeEvent] | None = None,
    ) -> CorrelationResult:
        t_start = time.perf_counter()
        policy = policy_override if policy_override is not None else self.policy
        self.classification_cache.configure(
            max_size=policy.classification_cache_size,
            ttl_seconds=policy.classification_cache_ttl_seconds,
        )
        now = (assessed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = _utc_now_iso(now)
        curr_id = normalized_incident.incident_id

        if not policy.enabled:
            summary = CandidateRetrievalSummary(
                retrieved=0,
                evaluated=0,
                rejected=0,
                skipped=0,
                candidate_limit=policy.max_candidates,
                truncated=False,
                search_scope=authorized_scope_id,
                retrieval_strategies=[],
                strategy_statuses=[],
                completeness_reasons=["correlation_disabled"],
                query_count=0,
                coverage_status=CoverageStatus.UNAVAILABLE,
                warnings=[],
            )
            _, _, disabled_breakdown = compute_correlation_confidence(
                decision=CorrelationDecision.DISABLED,
                evidence_coverage=0.0,
                evidence_reliability=0.0,
                relationship_consistency=0.0,
                temporal_consistency=0.0,
                retrieval_completeness=0.0,
                policy=policy,
            )
            return CorrelationResult(
                policy_version=policy.policy_version,
                decision=CorrelationDecision.DISABLED,
                correlation_score=None,
                confidence=0.0,
                confidence_level=CorrelationConfidenceLevel.NONE,
                evidence_coverage=0.0,
                verified_evidence_coverage=0.0,
                strict_verified_coverage=0.0,
                reliability_adjusted_coverage=0.0,
                confidence_breakdown=disabled_breakdown,
                dependency_availability=SourceAvailabilityStatus.UNKNOWN,
                topology_availability=SourceAvailabilityStatus.UNKNOWN,
                change_event_availability=SourceAvailabilityStatus.UNKNOWN,
                candidate_summary=summary,
                requires_human_review=True,
                review_reasons=[ReviewReasonCode.CORRELATION_DISABLED],
                explanation=build_overall_explanation(
                    current_id=curr_id,
                    decision=CorrelationDecision.DISABLED,
                    relationships=[],
                    candidate_summary=summary,
                    review_reasons=[ReviewReasonCode.CORRELATION_DISABLED],
                ),
                assessed_at=now_iso,
            )

        global_warnings: list[str] = []
        stage_ms: dict[str, float] = {}

        # Load dependencies, topology, and change events with explicit availability tracking
        t_sources = time.perf_counter()
        if _dependency_edges_override is not None:
            dep_edges = list(_dependency_edges_override)
            dep_avail = SourceAvailabilityStatus.LOADED if dep_edges else SourceAvailabilityStatus.EMPTY
        else:
            dep_edges, dep_avail, dep_warn = self._load_dependencies(authorized_scope_id)
            if dep_warn and dep_avail == SourceAvailabilityStatus.UNAVAILABLE:
                global_warnings.append(dep_warn)

        if _topology_links_override is not None:
            topo_links = list(_topology_links_override)
            topo_avail = SourceAvailabilityStatus.LOADED if topo_links else SourceAvailabilityStatus.EMPTY
        else:
            topo_links, topo_avail, topo_warn = self._load_topology(authorized_scope_id)
            if topo_warn and topo_avail == SourceAvailabilityStatus.UNAVAILABLE:
                global_warnings.append(topo_warn)

        if _change_events_override is not None:
            change_events = list(_change_events_override)
            change_avail = SourceAvailabilityStatus.LOADED if change_events else SourceAvailabilityStatus.EMPTY
        else:
            change_events = list(self.change_event_provider.list_changes(scope_id=authorized_scope_id))
            change_avail = SourceAvailabilityStatus.LOADED if change_events else SourceAvailabilityStatus.EMPTY
        stage_ms["load_sources"] = round((time.perf_counter() - t_sources) * 1000.0, 3)

        context = self.context_resolver.resolve(
            normalized_incident=normalized_incident,
            classification=classification,
            assessment=assessment,
            deduplication=deduplication,
            authorized_scope_id=authorized_scope_id,
            policy=policy,
            assessed_at=now,
            dependency_edges=dep_edges,
            topology_links=topo_links,
            change_events=change_events,
        )

        t_graph = time.perf_counter()
        dep_graph = ServiceDependencyGraph(
            context.dependency_edges,
            stale_days=policy.topology_stale_days,
            min_reliability=policy.min_dependency_reliability,
            reference_time=now,
        )
        topo_analyzer = TopologyCorrelationAnalyzer(
            context.topology_links,
            stale_days=policy.topology_stale_days,
            min_reliability=policy.min_topology_reliability,
            reference_time=now,
        )
        change_analyzer = ChangeEventCorrelationAnalyzer(
            context.change_events,
            post_change_window_minutes=policy.extended_window_minutes,
        )
        stage_ms["build_graphs"] = round((time.perf_counter() - t_graph) * 1000.0, 3)

        t_ret = time.perf_counter()
        retrieval = self.candidate_retriever.retrieve(
            context=context,
            dependency_graph=dep_graph,
            topology_analyzer=topo_analyzer,
            dependency_availability=dep_avail,
            topology_availability=topo_avail,
            preloaded_rows=_candidate_rows_override,
        )
        stage_ms["retrieve_candidates"] = round((time.perf_counter() - t_ret) * 1000.0, 3)

        global_warnings.extend(retrieval.warnings)
        missing_fields: set[str] = set()
        if dep_avail == SourceAvailabilityStatus.UNAVAILABLE or dep_graph.is_empty:
            missing_fields.add("service_dependency_graph")
        if topo_avail == SourceAvailabilityStatus.UNAVAILABLE or topo_analyzer.is_empty:
            missing_fields.add("infrastructure_topology")
        if change_analyzer.is_empty:
            missing_fields.add("change_events")
        if context.current_occurred_at is None:
            missing_fields.add("current.occurred_at")

        # Current incident classification hint (never alters authoritative classification)
        curr_entities = _entity_set(context.current_identity)
        curr_inferred = context.current_identity.resource_verification_status == IdentityVerificationStatus.INFERRED
        if classification is not None:
            curr_cat, curr_sub, curr_tentative = _classification_symptom_hint(classification)
        else:
            auto_curr_clf, _ = self._classify_cached(
                context.current_incident,
                authorized_scope_id=context.authorized_scope_id,
                policy=policy,
            )
            curr_cat, curr_sub, curr_tentative = _classification_symptom_hint(auto_curr_clf)

        # Effective freshness of loaded graphs
        dep_freshness = dep_graph.overall_freshness if not dep_graph.is_empty else FreshnessState.UNKNOWN
        topo_freshness = topo_analyzer.overall_freshness if not topo_analyzer.is_empty else FreshnessState.UNKNOWN
        if dep_freshness == FreshnessState.STALE and dep_avail == SourceAvailabilityStatus.LOADED:
            dep_avail = SourceAvailabilityStatus.STALE
        if topo_freshness == FreshnessState.STALE and topo_avail == SourceAvailabilityStatus.LOADED:
            topo_avail = SourceAvailabilityStatus.STALE

        relationships: list[RelationshipRecommendation] = []
        rejected: list[RejectedCandidateDiagnostic] = []
        graph_edges: list[IncidentGraphEdge] = []
        all_negative_ev: list[CorrelationEvidence] = []
        all_contradictions: list[CorrelationEvidence] = []
        all_shared_resources: list[str] = []

        # Execution-level flags (NEVER used to contaminate individual pair confidence!)
        any_cycle = False
        any_stale_exec = False
        any_cross_env_exec = False
        any_inferred_exec = curr_inferred
        any_future_ts = False
        any_unknown_freshness = False
        any_low_reliability_anchor = False

        candidate_timestamps: dict[str, str | None] = {}
        candidate_services: dict[str, str | None] = {curr_id: context.current_identity.service_identity}
        cache_hits = 0
        cache_misses = 0
        t_eval_pairs = time.perf_counter()
        comp_score = _completeness_score(retrieval.coverage_status)

        for cand in retrieval.candidates:
            candidate_timestamps[cand.incident_id] = cand.normalized.occurred_at
            candidate_services[cand.incident_id] = cand.identity.service_identity

            # Analyze dependency & topology BEFORE env compatibility (permits authorized cross-env links)
            dep_res = dep_graph.find_relationship(
                context.current_identity.service_identity,
                cand.identity.service_identity,
                max_depth=policy.max_graph_depth,
                max_visited_nodes=policy.max_visited_nodes,
            )
            any_cycle = any_cycle or dep_res.cycle_detected
            any_stale_exec = any_stale_exec or dep_res.stale

            topo_res = topo_analyzer.analyze(context.current_identity, cand.identity)
            any_stale_exec = any_stale_exec or topo_res.stale

            has_shared_link = bool(dep_res.is_reliable_anchor or topo_res.is_strong_anchor)

            compat = self.compatibility_validator.validate(
                context=context,
                candidate=cand,
                has_authorized_shared_dependency_or_topology=has_shared_link,
            )
            if not compat.eligible:
                if compat.rejection is not None:
                    rejected.append(compat.rejection)
                continue
            any_cross_env_exec = any_cross_env_exec or compat.cross_environment

            cand_entities = _entity_set(cand.identity)
            change_res = change_analyzer.analyze(
                current_entities=curr_entities,
                current_occurred_at=context.current_occurred_at,
                candidate_entities=cand_entities,
                candidate_occurred_at=cand.occurred_at,
                scope_id=context.authorized_scope_id,
            )

            temp_res = self.temporal_analyzer.analyze(
                current_occurred_at=context.current_occurred_at,
                candidate_occurred_at=cand.occurred_at,
                policy=policy,
                current_resolved_at=context.current_resolved_at,
                candidate_resolved_at=cand.resolved_at,
                has_dependency_or_topology=(dep_res.found or topo_res.is_strong_anchor),
                clock_now=now,
            )
            if temp_res.window_tier == "FUTURE_INVALID":
                any_future_ts = True

            # Only invoke cached classifier when candidate lacks stored classification AND has relevant link/host/overlap
            cand_cat = cand.classification_category
            cand_sub = cand.classification_subcategory
            cand_tentative = False
            needs_clf = (
                (cand_cat is None or cand_cat == "UNKNOWN")
                and (
                    dep_res.found
                    or (topo_res.score is not None and topo_res.score >= 0.65)
                    or change_res.is_strong_anchor
                )
            )
            if needs_clf:
                c_clf, hit = self._classify_cached(
                    cand.normalized,
                    authorized_scope_id=context.authorized_scope_id,
                    policy=policy,
                )
                if hit:
                    cache_hits += 1
                else:
                    cache_misses += 1
                cand_cat, cand_sub, cand_tentative = _classification_symptom_hint(c_clf)

            sym_tentative = curr_tentative or cand_tentative
            sym_res = self.symptom_analyzer.analyze(
                current_title=context.current_incident.title,
                current_description=context.current_incident.description,
                current_category=curr_cat,
                current_subcategory=curr_sub,
                current_alert_name=context.current_incident.alert_name,
                candidate_title=cand.title,
                candidate_description=cand.description,
                candidate_category=cand_cat,
                candidate_subcategory=cand_sub,
                candidate_alert_name=cand.alert_name,
                tentative_classification_hint=sym_tentative,
            )

            # Pair-local identity properties (strictly isolated from other candidates!)
            same_service = bool(
                context.current_identity.service_identity
                and cand.identity.service_identity
                and context.current_identity.service_identity.lower() == cand.identity.service_identity.lower()
            )
            same_resource = bool(
                context.current_identity.resource_identity
                and cand.identity.resource_identity
                and context.current_identity.resource_identity.lower() == cand.identity.resource_identity.lower()
            )
            resource_verified_both = bool(
                same_resource
                and context.current_identity.resource_verification_status == IdentityVerificationStatus.VERIFIED
                and cand.identity.resource_verification_status == IdentityVerificationStatus.VERIFIED
            )
            cand_inferred = cand.identity.resource_verification_status == IdentityVerificationStatus.INFERRED
            pair_has_inferred = curr_inferred or cand_inferred
            any_inferred_exec = any_inferred_exec or cand_inferred

            identity_score: float | None
            identity_ver = IdentityVerificationStatus.UNKNOWN
            identity_rel = 0.0
            if same_service and resource_verified_both:
                identity_score, identity_ver, identity_rel = 1.0, IdentityVerificationStatus.VERIFIED, 1.0
            elif resource_verified_both:
                identity_score, identity_ver, identity_rel = 0.90, IdentityVerificationStatus.VERIFIED, 0.95
            elif same_service:
                identity_score, identity_ver, identity_rel = 0.70, IdentityVerificationStatus.REPORTED, 0.75
            elif same_resource:
                if pair_has_inferred:
                    identity_score, identity_ver, identity_rel = 0.55, IdentityVerificationStatus.INFERRED, 0.45
                else:
                    identity_score, identity_ver, identity_rel = 0.75, IdentityVerificationStatus.REPORTED, 0.70
            elif context.current_identity.service_identity and cand.identity.service_identity:
                identity_score, identity_ver, identity_rel = 0.0, IdentityVerificationStatus.REPORTED, 0.70
            else:
                identity_score = None

            factor_scores = FactorScores(
                temporal=temp_res.score,
                dependency=dep_res.score,
                topology=topo_res.score,
                symptom=sym_res.score,
                identity=identity_score,
                change_event=change_res.score,
            )
            factor_verification = {
                "temporal": IdentityVerificationStatus.VERIFIED if temp_res.score is not None else IdentityVerificationStatus.UNKNOWN,
                "dependency": dep_res.verification_status,
                "topology": topo_res.verification_status,
                "symptom": (
                    IdentityVerificationStatus.INFERRED
                    if sym_tentative
                    else (IdentityVerificationStatus.REPORTED if sym_res.score is not None else IdentityVerificationStatus.UNKNOWN)
                ),
                "identity": identity_ver,
                "change_event": change_res.verification_status,
            }
            sym_rel = (
                (0.65 if sym_tentative else 0.75)
                if (sym_res.score is not None and not sym_res.is_generic_only)
                else (0.40 if sym_res.score is not None else 0.0)
            )
            factor_reliability = {
                "temporal": 0.95 if temp_res.score is not None else 0.0,
                "dependency": dep_res.reliability,
                "topology": topo_res.reliability,
                "symptom": sym_rel,
                "identity": identity_rel,
                "change_event": change_res.reliability,
            }

            scoring = compute_weighted_score(
                factor_scores=factor_scores,
                factor_verification=factor_verification,
                factor_reliability=factor_reliability,
                policy=policy,
                has_dependency_anchor=dep_res.is_reliable_anchor,
                has_topology_anchor=topo_res.is_strong_anchor,
                has_change_anchor=change_res.is_strong_anchor,
                has_resource_symptom_anchor=(resource_verified_both and sym_res.has_common_symptom),
            )

            # Determine pair-level freshness state strictly from relevant links
            link_fresh_states: list[FreshnessState] = []
            if dep_res.found:
                link_fresh_states.append(dep_res.freshness)
            if topo_res.shared_components and not topo_res.relationship_paths[0].startswith(("shared_host:", "same_cluster:", "same_region:")):
                link_fresh_states.append(topo_res.freshness)
            pair_freshness = (
                _combine_freshness(*link_fresh_states)
                if link_fresh_states
                else FreshnessState.UNKNOWN
            )
            pair_stale = bool(dep_res.stale or topo_res.stale)
            pair_unknown_freshness = bool(
                (dep_res.found and dep_res.freshness == FreshnessState.UNKNOWN)
                or (topo_res.score is not None and topo_res.score >= 0.65 and topo_res.freshness == FreshnessState.UNKNOWN)
            )
            any_unknown_freshness = any_unknown_freshness or pair_unknown_freshness

            if (dep_res.found and not dep_res.is_reliable_anchor) or (
                topo_res.score is not None and topo_res.score >= 0.65 and not topo_res.is_strong_anchor
            ):
                any_low_reliability_anchor = True

            # Build relationship types, supporting, negative & contradictory evidence
            rel_types: list[RelationshipType] = []
            applied_rules: list[str] = [c.rule_id for c in compat.checks]
            supporting_ev: list[CorrelationEvidence] = []
            negative_ev: list[CorrelationEvidence] = []
            contradictory_ev: list[CorrelationEvidence] = []
            direction = RelationshipDirection.SYMMETRIC

            if temp_res.score is not None and temp_res.window_tier in ("STRONG", "STANDARD"):
                rel_types.append(RelationshipType.TEMPORALLY_RELATED)
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="temporal",
                        source_field="occurred_at",
                        summary=temp_res.explanation[:350],
                        verification_status=IdentityVerificationStatus.VERIFIED,
                        reliability=0.95,
                    )
                )
            elif temp_res.window_tier == "OUTSIDE":
                negative_ev.append(
                    CorrelationEvidence(
                        factor="temporal",
                        source_field="occurred_at",
                        summary=temp_res.explanation[:350],
                        verification_status=IdentityVerificationStatus.VERIFIED,
                        reliability=0.90,
                    )
                )
            elif temp_res.window_tier == "FUTURE_INVALID":
                contradictory_ev.append(
                    CorrelationEvidence(
                        factor="temporal",
                        source_field="occurred_at",
                        summary=temp_res.explanation[:350],
                        verification_status=IdentityVerificationStatus.UNKNOWN,
                        reliability=0.20,
                        temporal_valid=False,
                    )
                )

            if same_service:
                rel_types.append(RelationshipType.SAME_SERVICE)
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="identity",
                        source_field="service",
                        summary=f"Same service '{context.current_identity.service_identity}'.",
                        verification_status=identity_ver,
                        reliability=identity_rel,
                    )
                )
            if same_resource:
                rel_types.append(RelationshipType.SAME_RESOURCE)
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="identity",
                        source_field="resource",
                        summary=f"Same resource '{context.current_identity.resource_identity}'.",
                        verification_status=identity_ver,
                        reliability=identity_rel,
                    )
                )

            if dep_res.found:
                rel_types.append(RelationshipType.SERVICE_DEPENDENCY)
                applied_rules.append("CORR_DEP_GRAPH_BFS")
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="dependency",
                        source_field="service_dependencies",
                        summary=dep_res.explanation[:350],
                        verification_status=dep_res.verification_status,
                        reliability=dep_res.reliability,
                        temporal_valid=(dep_res.freshness == FreshnessState.FRESH),
                    )
                )
                if dep_res.direction == "A_DEPENDS_ON_B":
                    direction = RelationshipDirection.CANDIDATE_TO_CURRENT
                    rel_types.append(RelationshipType.POTENTIAL_EFFECT_OF)
                    if sym_res.has_common_symptom:
                        rel_types.append(RelationshipType.CASCADE_MEMBER)
                elif dep_res.direction == "B_DEPENDS_ON_A":
                    direction = RelationshipDirection.CURRENT_TO_CANDIDATE
                    rel_types.append(RelationshipType.POTENTIAL_CAUSE_OF)
                    if sym_res.has_common_symptom:
                        rel_types.append(RelationshipType.CASCADE_MEMBER)
                elif dep_res.direction == "SHARED_DEPENDENCY":
                    rel_types.append(RelationshipType.POTENTIAL_COMMON_CAUSE)
            elif dep_res.score == 0.0 and dep_res.freshness == FreshnessState.FRESH:
                negative_ev.append(
                    CorrelationEvidence(
                        factor="dependency",
                        source_field="service_dependencies",
                        summary=dep_res.explanation[:350],
                        verification_status=dep_res.verification_status,
                        reliability=dep_res.reliability,
                    )
                )

            if topo_res.shared_components:
                all_shared_resources.extend(topo_res.shared_components)
            if topo_res.score is not None and topo_res.score >= 0.65:
                rel_types.append(RelationshipType.SHARED_INFRASTRUCTURE)
                if RelationshipType.POTENTIAL_COMMON_CAUSE not in rel_types:
                    rel_types.append(RelationshipType.POTENTIAL_COMMON_CAUSE)
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="topology",
                        source_field="infrastructure_relationships",
                        summary=topo_res.explanation[:350],
                        verification_status=topo_res.verification_status,
                        reliability=topo_res.reliability,
                        temporal_valid=(topo_res.freshness == FreshnessState.FRESH),
                    )
                )
            elif topo_res.score == 0.0 and topo_res.freshness == FreshnessState.FRESH:
                negative_ev.append(
                    CorrelationEvidence(
                        factor="topology",
                        source_field="infrastructure_relationships",
                        summary=topo_res.explanation[:350],
                        verification_status=topo_res.verification_status,
                        reliability=topo_res.reliability,
                    )
                )

            if sym_res.has_common_symptom:
                rel_types.append(RelationshipType.COMMON_SYMPTOM)
            if sym_res.has_common_error_signature:
                rel_types.append(RelationshipType.COMMON_ERROR_SIGNATURE)
            if sym_res.compatibility_rule_id:
                applied_rules.append(sym_res.compatibility_rule_id)
            if sym_res.score is not None and sym_res.score > 0.0:
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="symptom",
                        source_field="title/description/codes",
                        summary=sym_res.explanation[:350],
                        verification_status=factor_verification["symptom"],
                        reliability=sym_rel,
                        rule_id=sym_res.compatibility_rule_id,
                    )
                )
            elif sym_res.score == 0.0:
                negative_ev.append(
                    CorrelationEvidence(
                        factor="symptom",
                        source_field="title/description/codes",
                        summary="No compatible symptoms or shared technical signatures observed.",
                        verification_status=IdentityVerificationStatus.REPORTED,
                        reliability=0.70,
                    )
                )

            if change_res.common_change_event_ids:
                rel_types.append(RelationshipType.COMMON_CHANGE_EVENT)
                applied_rules.append("CORR_COMMON_CHANGE_EVENT")
                supporting_ev.append(
                    CorrelationEvidence(
                        factor="change_event",
                        source_field="change_events",
                        summary=change_res.explanation[:350],
                        verification_status=change_res.verification_status,
                        reliability=change_res.reliability,
                    )
                )

            # Contradictory temporal order check for directed dependency
            if dep_res.found and temp_res.difference_seconds is not None:
                skew = float(policy.clock_skew_seconds)
                if dep_res.direction == "A_DEPENDS_ON_B" and temp_res.difference_seconds > skew:
                    contradictory_ev.append(
                        CorrelationEvidence(
                            factor="temporal_order",
                            source_field="occurred_at",
                            summary="Downstream incident appears earlier than upstream dependency incident (possible delayed alert).",
                            verification_status=IdentityVerificationStatus.REPORTED,
                            reliability=0.60,
                        )
                    )
                elif dep_res.direction == "B_DEPENDS_ON_A" and temp_res.difference_seconds < -skew:
                    contradictory_ev.append(
                        CorrelationEvidence(
                            factor="temporal_order",
                            source_field="occurred_at",
                            summary="Downstream candidate appears earlier than current upstream incident (possible delayed alert).",
                            verification_status=IdentityVerificationStatus.REPORTED,
                            reliability=0.60,
                        )
                    )

            rel_types = list(dict.fromkeys(rel_types))
            has_contradiction = bool(contradictory_ev)
            ev_cov = scoring.breakdown.evidence_coverage

            # Decisive negative evidence: outside temporal window with no dep/topo/change link
            decisive_incompat = bool(
                temp_res.window_tier == "OUTSIDE"
                and not dep_res.found
                and not (topo_res.score is not None and topo_res.score >= 0.65)
                and not change_res.is_strong_anchor
            )

            # Evidence-aware pair decision logic (NO low-coverage NOT_CORRELATED fallback!)
            decision_rationale = ""
            if (
                scoring.score >= policy.strong_threshold
                and ev_cov >= policy.min_evidence_coverage
                and scoring.has_reliable_anchor
                and not pair_stale
                and not pair_unknown_freshness
                and not has_contradiction
            ):
                pair_decision = CorrelationDecision.CORRELATED
                decision_rationale = (
                    f"Score {scoring.score:.2f} >= {policy.strong_threshold:.2f} with coverage {ev_cov:.2f}, "
                    "verified fresh anchor, and no contradictions."
                )
            elif (
                scoring.score >= policy.possible_threshold
                and (scoring.has_reliable_anchor or dep_res.found or (topo_res.score is not None and topo_res.score >= 0.65) or change_res.is_strong_anchor)
                and ev_cov >= 0.40
            ):
                pair_decision = CorrelationDecision.POSSIBLY_CORRELATED
                decision_rationale = (
                    f"Supporting evidence present (score={scoring.score:.2f}, coverage={ev_cov:.2f}), "
                    "but one or more strong correlation criteria were not met."
                )
            elif (
                scoring.score >= policy.possible_threshold
                and dep_graph.is_empty
                and topo_analyzer.is_empty
                and sym_res.has_common_symptom
                and not sym_res.is_generic_only
            ):
                pair_decision = CorrelationDecision.POSSIBLY_CORRELATED
                decision_rationale = (
                    "Non-generic compatible symptoms suggest possible relationship while topology/dependencies are unavailable."
                )
            elif decisive_incompat:
                pair_decision = CorrelationDecision.NOT_CORRELATED
                decision_rationale = (
                    "Outside permitted occurrence windows with no dependency, topology, or change-event link."
                )
            elif ev_cov >= policy.min_evidence_coverage and scoring.score < policy.weak_threshold:
                pair_decision = CorrelationDecision.NOT_CORRELATED
                decision_rationale = (
                    f"Sufficient evidence coverage ({ev_cov:.2f} >= {policy.min_evidence_coverage:.2f}) "
                    f"with low correlation score ({scoring.score:.2f} < {policy.weak_threshold:.2f})."
                )
            elif (
                ev_cov >= policy.min_evidence_coverage
                and not dep_res.found
                and not (topo_res.score is not None and topo_res.score >= 0.65)
                and not change_res.is_strong_anchor
                and not sym_res.has_common_symptom
            ):
                pair_decision = CorrelationDecision.NOT_CORRELATED
                decision_rationale = (
                    f"Sufficient evidence coverage ({ev_cov:.2f}) shows no dependency, topology, change, or symptom relationship."
                )
            else:
                pair_decision = CorrelationDecision.INSUFFICIENT_EVIDENCE
                decision_rationale = (
                    f"Evidence coverage ({ev_cov:.2f}) is below minimum ({policy.min_evidence_coverage:.2f}) "
                    "without decisive incompatibility or qualifying supporting anchor."
                )

            # Pair-local reliability & consistency (NEVER hardcoded & NEVER contaminated by other pairs!)
            if pair_decision == CorrelationDecision.NOT_CORRELATED:
                ev_pool = negative_ev if negative_ev else supporting_ev
                avg_rel = sum(e.reliability for e in ev_pool) / len(ev_pool) if ev_pool else 0.0
                rel_consistency = 0.90 if not supporting_ev else max(0.35, 0.90 - 0.15 * len(supporting_ev))
            else:
                avg_rel = sum(e.reliability for e in supporting_ev) / len(supporting_ev) if supporting_ev else 0.0
                rel_consistency = 0.90 if not has_contradiction else 0.50

            pair_conf, pair_conf_level, pair_conf_bd = compute_correlation_confidence(
                decision=pair_decision,
                evidence_coverage=ev_cov,
                evidence_reliability=avg_rel,
                relationship_consistency=rel_consistency,
                temporal_consistency=temp_res.temporal_consistency,
                retrieval_completeness=comp_score,
                topology_stale=pair_stale,
                topology_freshness_unknown=pair_unknown_freshness,
                has_inferred_identity=pair_has_inferred,
                has_contradiction=has_contradiction,
                decisive_incompatibility=decisive_incompat,
                policy=policy,
            )

            # Demote CORRELATED -> POSSIBLY_CORRELATED if confidence falls below medium_confidence
            if pair_decision == CorrelationDecision.CORRELATED and pair_conf < policy.medium_confidence:
                pair_decision = CorrelationDecision.POSSIBLY_CORRELATED
                decision_rationale += f" Demoted because confidence ({pair_conf:.2f}) < medium threshold ({policy.medium_confidence:.2f})."

            pair_review_reasons: list[ReviewReasonCode] = [ReviewReasonCode.RECOMMENDATION_ONLY]
            if pair_conf < policy.high_confidence:
                pair_review_reasons.append(ReviewReasonCode.BELOW_HIGH_CONFIDENCE)
            if ev_cov < policy.min_evidence_coverage:
                pair_review_reasons.append(ReviewReasonCode.INSUFFICIENT_EVIDENCE_COVERAGE)
            if pair_stale:
                pair_review_reasons.append(ReviewReasonCode.STALE_TOPOLOGY)
            if pair_unknown_freshness:
                pair_review_reasons.append(ReviewReasonCode.UNKNOWN_TOPOLOGY_FRESHNESS)
            if pair_has_inferred:
                pair_review_reasons.append(ReviewReasonCode.INFERRED_IDENTITY)
            if has_contradiction:
                pair_review_reasons.append(ReviewReasonCode.CONTRADICTORY_EVIDENCE)
            if compat.cross_environment:
                pair_review_reasons.append(ReviewReasonCode.CROSS_ENVIRONMENT_RELATIONSHIP)
            if cand.incident_id in context.uncertain_duplicate_ids:
                pair_review_reasons.append(ReviewReasonCode.UNCERTAIN_DEDUPLICATION)
            if temp_res.window_tier == "FUTURE_INVALID":
                pair_review_reasons.append(ReviewReasonCode.FUTURE_TIMESTAMP_BEYOND_SKEW)
            elif temp_res.difference_seconds is None:
                pair_review_reasons.append(ReviewReasonCode.MISSING_LIFECYCLE_OR_TIMESTAMP)
            if (dep_res.found and not dep_res.is_reliable_anchor) or (
                topo_res.score is not None and topo_res.score >= 0.65 and not topo_res.is_strong_anchor
            ):
                pair_review_reasons.append(ReviewReasonCode.LOW_RELIABILITY_ANCHOR)

            all_negative_ev.extend(negative_ev)
            all_contradictions.extend(contradictory_ev)

            edge_id = _canonical_edge_id(curr_id, cand.incident_id, direction, policy.policy_version)
            explanation = build_pair_explanation(
                current_id=curr_id,
                candidate_id=cand.incident_id,
                decision=pair_decision,
                score=scoring.score,
                confidence=pair_conf,
                relationship_types=[t.value for t in rel_types],
                dependency_path=list(dep_res.path),
                shared_components=list(topo_res.shared_components),
                temporal_diff_seconds=temp_res.difference_seconds,
                has_contradiction=has_contradiction,
            )

            rec = RelationshipRecommendation(
                edge_id=edge_id,
                incident_id=cand.incident_id,
                relationship_types=rel_types,
                direction=direction,
                decision=pair_decision,
                correlation_score=scoring.score,
                confidence=pair_conf,
                confidence_level=pair_conf_level,
                evidence_coverage=ev_cov,
                verified_evidence_coverage=scoring.breakdown.strict_verified_coverage,
                strict_verified_coverage=scoring.breakdown.strict_verified_coverage,
                reliability_adjusted_coverage=scoring.breakdown.reliability_adjusted_coverage,
                confidence_breakdown=pair_conf_bd,
                freshness_state=pair_freshness,
                temporal_difference_seconds=temp_res.difference_seconds,
                dependency_path=list(dep_res.path),
                shared_components=list(topo_res.shared_components),
                change_event_ids=list(change_res.common_change_event_ids),
                factor_scores=factor_scores,
                score_breakdown=scoring.breakdown,
                applied_rules=sorted(set(applied_rules)),
                supporting_evidence=supporting_ev,
                negative_evidence=negative_ev,
                contradictory_evidence=contradictory_ev,
                decision_rationale=decision_rationale,
                requires_human_review=True,
                review_reasons=list(dict.fromkeys(pair_review_reasons)),
                explanation=explanation,
            )
            relationships.append(rec)

            if pair_decision in (CorrelationDecision.CORRELATED, CorrelationDecision.POSSIBLY_CORRELATED):
                src_id = cand.incident_id if direction == RelationshipDirection.CANDIDATE_TO_CURRENT else curr_id
                tgt_id = curr_id if direction == RelationshipDirection.CANDIDATE_TO_CURRENT else cand.incident_id
                if direction == RelationshipDirection.SYMMETRIC:
                    src_id, tgt_id = sorted((curr_id, cand.incident_id))
                graph_edges.append(
                    IncidentGraphEdge(
                        edge_id=edge_id,
                        source_incident_id=src_id,
                        target_incident_id=tgt_id,
                        relationship_types=rel_types,
                        direction=direction,
                        correlation_score=scoring.score,
                        confidence=pair_conf,
                        evidence_coverage=ev_cov,
                        applied_rules=rec.applied_rules,
                        supporting_evidence=supporting_ev,
                        contradictory_evidence=contradictory_ev,
                        policy_version=policy.policy_version,
                        assessed_at=now_iso,
                    )
                )

        stage_ms["evaluate_pairs"] = round((time.perf_counter() - t_eval_pairs) * 1000.0, 3)

        # Deterministic sorting of recommendations & graph edges (permutation-invariant!)
        decision_rank = {
            CorrelationDecision.CORRELATED: 0,
            CorrelationDecision.POSSIBLY_CORRELATED: 1,
            CorrelationDecision.AMBIGUOUS: 2,
            CorrelationDecision.INSUFFICIENT_EVIDENCE: 3,
            CorrelationDecision.NOT_CORRELATED: 4,
            CorrelationDecision.DISABLED: 5,
        }
        relationships.sort(
            key=lambda r: (decision_rank[r.decision], -r.correlation_score, -r.confidence, r.incident_id)
        )
        graph_edges.sort(key=lambda e: e.edge_id)

        related_ids = sorted({r.incident_id for r in relationships if r.decision == CorrelationDecision.CORRELATED})
        possible_ids = sorted({r.incident_id for r in relationships if r.decision == CorrelationDecision.POSSIBLY_CORRELATED})
        insufficient_ids = [r.incident_id for r in relationships if r.decision == CorrelationDecision.INSUFFICIENT_EVIDENCE]

        t_post = time.perf_counter()
        cascade = self.cascade_detector.detect(
            current_incident_id=curr_id,
            current_occurred_at=normalized_incident.occurred_at,
            relationships=relationships,
            candidate_timestamps=candidate_timestamps,
        )
        rca_candidates, rca_ambiguous = self.root_cause_ranker.rank(
            current_incident_id=curr_id,
            relationships=relationships,
            policy=policy,
        )
        group, is_large_group = self.grouping_engine.build_group(
            current_incident_id=curr_id,
            edges=graph_edges,
            incident_services=candidate_services,
            incident_timestamps={curr_id: normalized_incident.occurred_at, **candidate_timestamps},
            shared_resources=all_shared_resources,
            root_cause_candidate_ids=[c.candidate_id for c in rca_candidates[:3]],
            policy=policy,
        )
        stage_ms["cascade_rca_group"] = round((time.perf_counter() - t_post) * 1000.0, 3)

        # Explicit overall decision aggregation (NEVER hides INSUFFICIENT_EVIDENCE behind NOT_CORRELATED!)
        top_breakdown = None
        if not retrieval.candidates and not rejected:
            if retrieval.coverage_status in (CoverageStatus.PARTIAL, CoverageStatus.TRUNCATED, CoverageStatus.UNAVAILABLE):
                overall_decision = CorrelationDecision.INSUFFICIENT_EVIDENCE
                top_score = None
                top_ev_cov = 0.0
                top_ver_cov = 0.0
                top_rel_cov = 0.0
                top_conf, _, top_breakdown = compute_correlation_confidence(
                    decision=CorrelationDecision.INSUFFICIENT_EVIDENCE,
                    evidence_coverage=0.0,
                    evidence_reliability=0.0,
                    relationship_consistency=0.0,
                    temporal_consistency=0.0,
                    retrieval_completeness=comp_score,
                    policy=policy,
                )
            else:
                overall_decision = CorrelationDecision.NOT_CORRELATED
                top_score = 0.0
                top_ev_cov = 0.0
                top_ver_cov = 0.0
                top_rel_cov = 0.0
                top_conf, _, top_breakdown = compute_correlation_confidence(
                    decision=CorrelationDecision.NOT_CORRELATED,
                    evidence_coverage=0.0,
                    evidence_reliability=0.90,
                    relationship_consistency=0.90,
                    temporal_consistency=0.90,
                    retrieval_completeness=comp_score,
                    policy=policy,
                )
        elif rca_ambiguous and (related_ids or possible_ids):
            overall_decision = CorrelationDecision.AMBIGUOUS
            best = relationships[0]
            top_score = best.correlation_score
            top_ev_cov = best.evidence_coverage
            top_ver_cov = best.strict_verified_coverage
            top_rel_cov = best.reliability_adjusted_coverage
            top_conf, _, top_breakdown = compute_correlation_confidence(
                decision=CorrelationDecision.AMBIGUOUS,
                evidence_coverage=best.evidence_coverage,
                evidence_reliability=best.confidence_breakdown.evidence_reliability if best.confidence_breakdown else best.confidence,
                relationship_consistency=0.60,
                temporal_consistency=best.confidence_breakdown.temporal_consistency if best.confidence_breakdown else 0.70,
                retrieval_completeness=comp_score,
                policy=policy,
            )
        elif related_ids:
            overall_decision = CorrelationDecision.CORRELATED
            best = next(r for r in relationships if r.decision == CorrelationDecision.CORRELATED)
            top_score = best.correlation_score
            top_conf = best.confidence
            top_ev_cov = best.evidence_coverage
            top_ver_cov = best.strict_verified_coverage
            top_rel_cov = best.reliability_adjusted_coverage
            top_breakdown = best.confidence_breakdown
        elif possible_ids:
            overall_decision = CorrelationDecision.POSSIBLY_CORRELATED
            best = next(r for r in relationships if r.decision == CorrelationDecision.POSSIBLY_CORRELATED)
            top_score = best.correlation_score
            top_conf = best.confidence
            top_ev_cov = best.evidence_coverage
            top_ver_cov = best.strict_verified_coverage
            top_rel_cov = best.reliability_adjusted_coverage
            top_breakdown = best.confidence_breakdown
        elif insufficient_ids:
            overall_decision = CorrelationDecision.INSUFFICIENT_EVIDENCE
            sample = next(r for r in relationships if r.decision == CorrelationDecision.INSUFFICIENT_EVIDENCE)
            top_score = None
            top_ev_cov = sample.evidence_coverage
            top_ver_cov = sample.strict_verified_coverage
            top_rel_cov = sample.reliability_adjusted_coverage
            top_conf, _, top_breakdown = compute_correlation_confidence(
                decision=CorrelationDecision.INSUFFICIENT_EVIDENCE,
                evidence_coverage=sample.evidence_coverage,
                evidence_reliability=sample.confidence_breakdown.evidence_reliability if sample.confidence_breakdown else 0.0,
                relationship_consistency=sample.confidence_breakdown.relationship_consistency if sample.confidence_breakdown else 0.0,
                temporal_consistency=sample.confidence_breakdown.temporal_consistency if sample.confidence_breakdown else 0.0,
                retrieval_completeness=comp_score,
                policy=policy,
            )
        else:
            # All evaluated pairs are NOT_CORRELATED (or all candidates decisively rejected by compatibility)
            overall_decision = CorrelationDecision.NOT_CORRELATED
            if relationships:
                neg_rels = relationships
                top_score = neg_rels[0].correlation_score
                top_ev_cov = max(r.evidence_coverage for r in neg_rels)
                top_ver_cov = max(r.strict_verified_coverage for r in neg_rels)
                top_rel_cov = max(r.reliability_adjusted_coverage for r in neg_rels)
                avg_neg_rel = sum(
                    r.confidence_breakdown.evidence_reliability for r in neg_rels if r.confidence_breakdown
                ) / len(neg_rels)
                avg_neg_rc = sum(
                    r.confidence_breakdown.relationship_consistency for r in neg_rels if r.confidence_breakdown
                ) / len(neg_rels)
                avg_neg_tc = sum(
                    r.confidence_breakdown.temporal_consistency for r in neg_rels if r.confidence_breakdown
                ) / len(neg_rels)
                has_any_contra = any(bool(r.contradictory_evidence) for r in neg_rels)
                top_conf, _, top_breakdown = compute_correlation_confidence(
                    decision=CorrelationDecision.NOT_CORRELATED,
                    evidence_coverage=top_ev_cov,
                    evidence_reliability=avg_neg_rel,
                    relationship_consistency=avg_neg_rc,
                    temporal_consistency=avg_neg_tc,
                    retrieval_completeness=comp_score,
                    topology_stale=any_stale_exec,
                    topology_freshness_unknown=any_unknown_freshness,
                    has_inferred_identity=any_inferred_exec,
                    has_contradiction=has_any_contra,
                    decisive_incompatibility=all("Outside permitted occurrence" in r.decision_rationale for r in neg_rels),
                    policy=policy,
                )
            else:
                # Only rejected incompatible candidates exist
                top_score = 0.0
                top_ev_cov = 0.0
                top_ver_cov = 0.0
                top_rel_cov = 0.0
                top_conf, _, top_breakdown = compute_correlation_confidence(
                    decision=CorrelationDecision.NOT_CORRELATED,
                    evidence_coverage=0.0,
                    evidence_reliability=0.85,
                    relationship_consistency=0.90,
                    temporal_consistency=0.80,
                    retrieval_completeness=comp_score,
                    decisive_incompatibility=True,
                    policy=policy,
                )

        review_reasons: list[ReviewReasonCode] = [ReviewReasonCode.RECOMMENDATION_ONLY]
        if top_conf < policy.high_confidence:
            review_reasons.append(ReviewReasonCode.BELOW_HIGH_CONFIDENCE)
        if dep_avail == SourceAvailabilityStatus.UNAVAILABLE:
            review_reasons.append(ReviewReasonCode.DEPENDENCY_REPOSITORY_UNAVAILABLE)
        elif dep_graph.is_empty:
            review_reasons.append(ReviewReasonCode.MISSING_DEPENDENCY_GRAPH)
        if topo_avail == SourceAvailabilityStatus.UNAVAILABLE:
            review_reasons.append(ReviewReasonCode.TOPOLOGY_REPOSITORY_UNAVAILABLE)
        elif topo_analyzer.is_empty:
            review_reasons.append(ReviewReasonCode.MISSING_TOPOLOGY_DATA)
        if retrieval.coverage_status in (CoverageStatus.PARTIAL, CoverageStatus.UNAVAILABLE):
            review_reasons.append(ReviewReasonCode.INSUFFICIENT_RETRIEVAL_COMPLETENESS)
        if retrieval.truncated:
            review_reasons.append(ReviewReasonCode.CANDIDATE_RETRIEVAL_TRUNCATED)
        if any_stale_exec:
            review_reasons.append(ReviewReasonCode.STALE_TOPOLOGY)
            global_warnings.append("One or more dependency/topology edges are stale; confidence reduced.")
        if any_unknown_freshness:
            review_reasons.append(ReviewReasonCode.UNKNOWN_TOPOLOGY_FRESHNESS)
        if any_low_reliability_anchor:
            review_reasons.append(ReviewReasonCode.LOW_RELIABILITY_ANCHOR)
        if any_future_ts:
            review_reasons.append(ReviewReasonCode.FUTURE_TIMESTAMP_BEYOND_SKEW)
        if any_cycle:
            global_warnings.append("Cycle detected in service dependency graph; bounded BFS prevented infinite traversal.")
        if any_inferred_exec:
            review_reasons.append(ReviewReasonCode.INFERRED_IDENTITY)
        if rca_ambiguous:
            review_reasons.append(ReviewReasonCode.COMPETING_CAUSAL_HYPOTHESES)
        if any_cross_env_exec:
            review_reasons.append(ReviewReasonCode.CROSS_ENVIRONMENT_RELATIONSHIP)
        if cascade.potential_cascade_detected and len(cascade.members) >= 4:
            review_reasons.append(ReviewReasonCode.WIDESPREAD_CASCADE)
        if is_large_group:
            review_reasons.append(ReviewReasonCode.LARGE_CORRELATION_GROUP)
        if context.uncertain_duplicate_ids:
            review_reasons.append(ReviewReasonCode.UNCERTAIN_DEDUPLICATION)
        if context.current_occurred_at is None:
            review_reasons.append(ReviewReasonCode.MISSING_LIFECYCLE_OR_TIMESTAMP)
        if not rca_candidates and (related_ids or possible_ids):
            review_reasons.append(ReviewReasonCode.INSUFFICIENT_ROOT_CAUSE_EVIDENCE)

        summary = CandidateRetrievalSummary(
            retrieved=retrieval.retrieved_count,
            evaluated=len(relationships),
            rejected=len(rejected),
            skipped=retrieval.skipped_unauthorized + retrieval.skipped_duplicates,
            candidate_limit=policy.max_candidates,
            truncated=retrieval.truncated,
            search_scope=authorized_scope_id,
            retrieval_strategies=list(retrieval.strategies),
            strategy_statuses=list(retrieval.strategy_statuses),
            completeness_reasons=list(retrieval.completeness_reasons),
            query_count=retrieval.query_count,
            coverage_status=retrieval.coverage_status,
            warnings=list(retrieval.warnings),
        )

        diagnostics_payload: dict[str, Any] | None = None
        if policy.diagnostics_enabled:
            stage_ms["total"] = round((time.perf_counter() - t_start) * 1000.0, 3)
            diagnostics_payload = {
                "stage_timings_ms": stage_ms,
                "cache_stats": self.classification_cache.stats(),
                "run_cache_hits": cache_hits,
                "run_cache_misses": cache_misses,
                "graph_nodes": dep_graph.node_count,
                "graph_edges": dep_graph.edge_count,
                "topology_links": topo_analyzer.link_count,
                "query_count": retrieval.query_count,
            }

        return CorrelationResult(
            policy_version=policy.policy_version,
            decision=overall_decision,
            correlation_score=top_score,
            confidence=top_conf,
            confidence_level=confidence_level_for(top_conf, policy),
            evidence_coverage=top_ev_cov,
            verified_evidence_coverage=top_ver_cov,
            strict_verified_coverage=top_ver_cov,
            reliability_adjusted_coverage=top_rel_cov,
            confidence_breakdown=top_breakdown,
            dependency_availability=dep_avail,
            topology_availability=topo_avail,
            change_event_availability=change_avail,
            dependency_freshness=dep_freshness,
            topology_freshness=topo_freshness,
            negative_evidence=all_negative_ev[:20],
            contradictions=all_contradictions[:20],
            diagnostics=diagnostics_payload,
            related_incident_ids=related_ids,
            possible_incident_ids=possible_ids,
            relationships=relationships,
            relationship_graph=graph_edges,
            candidate_summary=summary,
            rejected_candidates=rejected[:50],
            correlation_group=group,
            cascade_analysis=cascade,
            root_cause_candidates=rca_candidates,
            root_cause_ambiguous=rca_ambiguous,
            missing_fields=sorted(missing_fields),
            warnings=list(dict.fromkeys(global_warnings)),
            requires_human_review=True,
            review_reasons=list(dict.fromkeys(review_reasons)),
            explanation=build_overall_explanation(
                current_id=curr_id,
                decision=overall_decision,
                relationships=relationships,
                candidate_summary=summary,
                review_reasons=review_reasons,
            ),
            assessed_at=now_iso,
        )
