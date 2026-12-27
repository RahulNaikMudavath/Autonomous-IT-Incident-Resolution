"""Agent 01 — Triage & Correlation Agent (Step 1.6: incident correlation)."""

from datetime import datetime, timezone
import time

from pydantic import ValidationError

from agents.core.base import BaseAgent
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentMetadata, AgentOutput
from agents.core.enums import AgentType, ExecutionStatus
from agents.core.exceptions import AgentInputValidationError
from agents.triage.ai.schemas import AIConfigSnapshot, AIExecutionStatus
from agents.triage.ai.service import AITriageService
from agents.triage.assessment.engine import AssessmentEngine
from agents.triage.assessment.enums import AssessmentBasis, AssessmentStatus
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.classification.classifier import IncidentClassifier
from agents.triage.classification.scorer import ClassificationPolicy
from agents.triage.correlation.engine import CorrelationEngine
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.deduplication.engine import DeduplicationEngine
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.ingestion import IncidentIngestionService
from agents.triage.normalizer import normalize_source, validate_nesting_depth
from agents.triage.schemas import TriageInputPayload, TriageResultPayload


class TriageCorrelationAgent(BaseAgent):
    """Step 1.6 implementation for Agent 01.

    Validates, ingests, normalizes, classifies, assesses severity/priority,
    produces deterministic deduplication recommendations, and computes
    evidence-driven incident correlation, grouping, cascade analysis, and
    preliminary root cause hypotheses without mutating incident records.
    """

    AGENT_ID = "triage_correlation"
    AGENT_NAME = "Triage & Correlation Agent"
    AGENT_VERSION = "0.7.0"
    DESCRIPTION = (
        "Validates, ingests, normalizes, classifies, assesses severity/priority, "
        "deduplicates, and correlates incidents with explainable recommendations."
    )
    CAPABILITIES = (
        "input_validation",
        "execution_tracking",
        "incident_ingestion",
        "incident_normalization",
        "incident_classification",
        "rule_based_classification",
        "explainable_classification",
        "confidence_scoring",
        "severity_assessment",
        "priority_assessment",
        "impact_assessment",
        "urgency_assessment",
        "sla_evaluation",
        "explainable_assessment",
        "incident_deduplication",
        "incident_fingerprinting",
        "exact_duplicate_detection",
        "near_duplicate_detection",
        "similarity_scoring",
        "canonical_incident_recommendation",
        "explainable_deduplication",
        "incident_correlation",
        "temporal_correlation",
        "service_dependency_analysis",
        "topology_correlation",
        "incident_relationship_scoring",
        "incident_grouping",
        "cascading_failure_detection",
        "root_cause_candidate_ranking",
        "explainable_correlation",
    )

    def __init__(
        self,
        *,
        ingestion_service: IncidentIngestionService | None = None,
        classifier: IncidentClassifier | None = None,
        assessment_engine: AssessmentEngine | None = None,
        deduplication_engine: DeduplicationEngine | None = None,
        correlation_engine: CorrelationEngine | None = None,
        ai_triage_service: AITriageService | None = None,
    ) -> None:
        self.ingestion_service = (
            ingestion_service if ingestion_service is not None else IncidentIngestionService()
        )
        self.classifier = classifier if classifier is not None else IncidentClassifier()
        self.assessment_engine = (
            assessment_engine if assessment_engine is not None else AssessmentEngine()
        )
        self.deduplication_engine = (
            deduplication_engine if deduplication_engine is not None else DeduplicationEngine()
        )
        self.correlation_engine = (
            correlation_engine if correlation_engine is not None else CorrelationEngine()
        )
        self.ai_triage_service = (
            ai_triage_service if ai_triage_service is not None else AITriageService()
        )

    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id=self.AGENT_ID,
            name=self.AGENT_NAME,
            agent_type=AgentType.TRIAGE,
            description=self.DESCRIPTION,
            version=self.AGENT_VERSION,
            enabled=True,
            capabilities=list(self.CAPABILITIES),
            input_schema_version="1.0",
            output_schema_version="1.0",
            foundation_stage=True,
        )

    def _correlation_policy_from_context(
        self, context: AgentExecutionContext
    ) -> CorrelationPolicy:
        snap = context.config_snapshot or {}
        if "triage_correlation_enabled" not in snap:
            return self.correlation_engine.policy
        base = self.correlation_engine.policy
        return base.model_copy(
            update={
                "enabled": bool(snap.get("triage_correlation_enabled", True)),
                "policy_version": str(
                    snap.get("triage_correlation_policy_version", base.policy_version)
                ),
                "strong_window_minutes": int(
                    snap.get("triage_correlation_strong_window_minutes", base.strong_window_minutes)
                ),
                "window_minutes": int(
                    snap.get("triage_correlation_window_minutes", base.window_minutes)
                ),
                "extended_window_minutes": int(
                    snap.get("triage_correlation_extended_window_minutes", base.extended_window_minutes)
                ),
                "active_window_minutes": int(
                    snap.get("triage_correlation_active_window_minutes", base.active_window_minutes)
                ),
                "clock_skew_seconds": int(
                    snap.get("triage_correlation_clock_skew_seconds", base.clock_skew_seconds)
                ),
                "strong_threshold": float(
                    snap.get("triage_correlation_strong_threshold", base.strong_threshold)
                ),
                "possible_threshold": float(
                    snap.get("triage_correlation_possible_threshold", base.possible_threshold)
                ),
                "min_evidence_coverage": float(
                    snap.get("triage_correlation_min_evidence_coverage", base.min_evidence_coverage)
                ),
                "high_confidence": float(
                    snap.get("triage_correlation_high_confidence", base.high_confidence)
                ),
                "medium_confidence": float(
                    snap.get("triage_correlation_medium_confidence", base.medium_confidence)
                ),
                "max_candidates": int(
                    snap.get("triage_correlation_max_candidates", base.max_candidates)
                ),
                "max_graph_depth": int(
                    snap.get("triage_correlation_max_graph_depth", base.max_graph_depth)
                ),
                "max_visited_nodes": int(
                    snap.get("triage_correlation_max_visited_nodes", base.max_visited_nodes)
                ),
                "max_group_size": int(
                    snap.get("triage_correlation_max_group_size", base.max_group_size)
                ),
                "max_group_depth": int(
                    snap.get("triage_correlation_max_group_depth", base.max_group_depth)
                ),
                "temporal_decay_minutes": float(
                    snap.get("triage_correlation_temporal_decay_minutes", base.temporal_decay_minutes)
                ),
                "min_dependency_reliability": float(
                    snap.get("triage_correlation_min_dependency_reliability", base.min_dependency_reliability)
                ),
                "min_topology_reliability": float(
                    snap.get("triage_correlation_min_topology_reliability", base.min_topology_reliability)
                ),
                "topology_stale_days": int(
                    snap.get("triage_correlation_max_verification_age_days", base.topology_stale_days)
                ),
                "classification_cache_size": int(
                    snap.get("triage_correlation_classification_cache_size", base.classification_cache_size)
                ),
                "classification_cache_ttl_seconds": int(
                    snap.get("triage_correlation_classification_cache_ttl_seconds", base.classification_cache_ttl_seconds)
                ),
                "diagnostics_enabled": bool(
                    snap.get("triage_correlation_diagnostics_enabled", base.diagnostics_enabled)
                ),
            }
        )

    def _deduplication_policy_from_context(
        self, context: AgentExecutionContext
    ) -> DeduplicationPolicy:
        snap = context.config_snapshot or {}
        if "triage_deduplication_enabled" not in snap:
            return self.deduplication_engine.policy
        base = self.deduplication_engine.policy
        return base.model_copy(
            update={
                "enabled": bool(snap.get("triage_deduplication_enabled", True)),
                "policy_version": str(
                    snap.get("triage_deduplication_policy_version", base.policy_version)
                ),
                "fingerprint_version": str(
                    snap.get("triage_deduplication_fingerprint_version", base.fingerprint_version)
                ),
                "window_minutes": int(
                    snap.get("triage_deduplication_window_minutes", base.window_minutes)
                ),
                "active_window_minutes": int(
                    snap.get(
                        "triage_deduplication_active_window_minutes",
                        base.active_window_minutes,
                    )
                ),
                "clock_skew_seconds": int(
                    snap.get("triage_deduplication_clock_skew_seconds", base.clock_skew_seconds)
                ),
                "near_threshold": float(
                    snap.get("triage_deduplication_near_threshold", base.near_threshold)
                ),
                "possible_threshold": float(
                    snap.get("triage_deduplication_possible_threshold", base.possible_threshold)
                ),
                "min_margin": float(
                    snap.get("triage_deduplication_min_margin", base.min_margin)
                ),
                "min_evidence_coverage": float(
                    snap.get(
                        "triage_deduplication_min_evidence_coverage",
                        base.min_evidence_coverage,
                    )
                ),
                "high_confidence": float(
                    snap.get("triage_deduplication_high_confidence", base.high_confidence)
                ),
                "max_candidates": int(
                    snap.get("triage_deduplication_max_candidates", base.max_candidates)
                ),
            }
        )

    def _assessment_policy_from_context(
        self, context: AgentExecutionContext
    ) -> AssessmentPolicy:
        snap = context.config_snapshot or {}
        if "triage_assessment_enabled" not in snap:
            return self.assessment_engine.policy
        base = self.assessment_engine.policy
        return base.model_copy(
            update={
                "enabled": bool(snap.get("triage_assessment_enabled", True)),
                "min_confidence": float(
                    snap.get("triage_assessment_min_confidence", base.min_confidence)
                ),
                "high_confidence": float(
                    snap.get("triage_assessment_high_confidence", base.high_confidence)
                ),
                "min_evidence_coverage": float(
                    snap.get(
                        "triage_assessment_min_evidence_coverage",
                        base.min_evidence_coverage,
                    )
                ),
                "policy_version": str(
                    snap.get("triage_assessment_policy_version", base.policy_version)
                ),
            }
        )

    def _ai_config_from_context(self, context: AgentExecutionContext) -> AIConfigSnapshot:
        snap = context.config_snapshot or {}
        if "triage_ai_enabled" not in snap:
            return AIConfigSnapshot(enabled=False)
        return AIConfigSnapshot(
            enabled=bool(snap.get("triage_ai_enabled", False)),
            provider=str(snap.get("triage_ai_provider", "gemini")),
            model=str(snap.get("triage_ai_model", "")),
            timeout_seconds=float(snap.get("triage_ai_timeout_seconds", 15.0)),
            max_retries=int(snap.get("triage_ai_max_retries", 1)),
            min_confidence=float(snap.get("triage_ai_min_confidence", 0.75)),
            max_candidates=int(snap.get("triage_ai_max_candidates", 10)),
            max_context_chars=int(snap.get("triage_ai_max_context_chars", 12000)),
            fallback_enabled=bool(snap.get("triage_ai_fallback_enabled", True)),
        )

    def _policy_from_context(self, context: AgentExecutionContext) -> ClassificationPolicy:
        snap = context.config_snapshot or {}
        if "triage_classification_enabled" not in snap:
            return self.classifier.policy
        return ClassificationPolicy(
            enabled=bool(snap.get("triage_classification_enabled", True)),
            min_confidence=float(snap.get("triage_classification_min_confidence", 0.60)),
            high_confidence=float(snap.get("triage_classification_high_confidence", 0.80)),
            min_margin=float(snap.get("triage_classification_min_margin", 0.10)),
            weights=self.classifier.policy.weights,
        )

    def validate_input(self, agent_input: AgentInput) -> AgentInput:
        base_validated = super().validate_input(agent_input)
        validate_nesting_depth(base_validated.payload)
        if base_validated.metadata:
            validate_nesting_depth(base_validated.metadata)

        canonical_source = normalize_source(base_validated.source)
        if canonical_source == "manual":
            try:
                payload = TriageInputPayload.model_validate(base_validated.payload)
            except ValidationError as exc:
                first_error = exc.errors()[0] if exc.errors() else {}
                loc = ".".join(str(p) for p in first_error.get("loc", ()))
                msg = first_error.get("msg", "Invalid triage input payload.")
                detail = f"{loc}: {msg}" if loc else msg
                raise AgentInputValidationError(f"Invalid triage input payload: {detail}") from exc
            return base_validated.model_copy(
                update={"payload": payload.model_dump(exclude_none=True)}
            )

        _, adapter = self.ingestion_service.select_adapter(canonical_source)
        if canonical_source != "database":
            adapter.normalize(
                incident_id=base_validated.incident_id,
                payload=base_validated.payload,
                metadata=base_validated.metadata,
            )
        return base_validated

    def execute(
        self,
        agent_input: AgentInput,
        context: AgentExecutionContext,
    ) -> AgentOutput:
        # 1. Validate shared agent input and source payload.
        validated_input = self.validate_input(agent_input)
        mono_start = time.monotonic()
        started_at = context.started_at

        # 2-5. Retrieve authoritative DB incident, select adapter, normalize & validate.
        normalized = self.ingestion_service.ingest_and_normalize(
            incident_id=context.incident_id,
            source=validated_input.source,
            payload=validated_input.payload,
            metadata=validated_input.metadata,
        )

        # 6-11. Extract features, evaluate rules, score, resolve, explain & validate.
        policy = self._policy_from_context(context)
        classification = self.classifier.classify(normalized, policy_override=policy)

        # 12. Deterministic severity & priority assessment (never mutates DB incident).
        assessment_policy = self._assessment_policy_from_context(context)
        assessment = self.assessment_engine.assess(
            normalized,
            classification=classification,
            policy_override=assessment_policy,
            assessment_basis=AssessmentBasis.CURRENT_STATE,
            assessed_at=started_at,
        )

        # 13. Deterministic, recommendation-only incident deduplication (Step 1.5).
        dedup_policy = self._deduplication_policy_from_context(context)
        deduplication = self.deduplication_engine.deduplicate(
            normalized,
            classification=classification,
            assessment=assessment,
            authorized_scope_id=context.tenant_id or "default",
            policy_override=dedup_policy,
            assessed_at=started_at,
        )

        # 14. Deterministic, recommendation-only incident correlation (Step 1.6).
        corr_policy = self._correlation_policy_from_context(context)
        correlation = self.correlation_engine.correlate(
            normalized,
            classification=classification,
            assessment=assessment,
            deduplication=deduplication,
            authorized_scope_id=context.tenant_id or "default",
            policy_override=corr_policy,
            assessed_at=started_at,
        )

        # 15. Optional, fail-safe AI-assisted triage & correlation (Step 1.7).
        # AI failures fall back gracefully and never break deterministic triage.
        ai_config = self._ai_config_from_context(context)
        ai_triage = self.ai_triage_service.analyze(
            normalized=normalized,
            classification=classification,
            assessment=assessment,
            correlation=correlation,
            config=ai_config,
        )

        # Preserve deterministic related_incident_ids unchanged while exposing validated AI
        # correlations separately inside ai_triage and hybrid_decision.
        top_severity = (
            None
            if assessment.assessment_status == AssessmentStatus.DISABLED
            else assessment.assessed_severity.value
        )
        top_priority = (
            None
            if assessment.assessment_status == AssessmentStatus.DISABLED
            else assessment.priority.value
        )

        normalization_status = (
            "partial" if normalized.normalization_warnings else "succeeded"
        )
        result_payload = TriageResultPayload(
            input_validated=True,
            normalization_status=normalization_status,
            normalized_incident=normalized,
            normalization_warnings=list(normalized.normalization_warnings),
            triage_status="not_implemented",
            classification=classification.model_dump(mode="json"),
            severity=top_severity,
            priority=top_priority,
            severity_priority_assessment=assessment.model_dump(mode="json"),
            deduplication=deduplication.model_dump(mode="json"),
            correlation=correlation.model_dump(mode="json"),
            correlated_incident_ids=list(correlation.related_incident_ids),
            ai_triage=ai_triage.model_dump(mode="json"),
        )

        ai_warnings: list[str] = []
        if ai_triage.ai_enabled and ai_triage.ai_status != AIExecutionStatus.COMPLETED and ai_triage.fallback_reason:
            ai_warnings.append(f"AI-assisted triage fallback ({ai_triage.ai_status.value}): {ai_triage.fallback_reason}")

        warnings = [
            "Advanced triage capabilities are not implemented.",
            *normalized.normalization_warnings,
            *classification.warnings,
            *assessment.warnings,
            *deduplication.warnings,
            *correlation.warnings,
            *ai_warnings,
        ]

        completed_at = datetime.now(timezone.utc)
        if completed_at < started_at:
            completed_at = started_at
        duration_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))

        # 12-13. Return structured output (persisted by AgentExecutionService via repository).
        return AgentOutput(
            schema_version="1.0",
            execution_id=context.execution_id,
            agent_id=self.AGENT_ID,
            agent_version=self.AGENT_VERSION,
            incident_id=context.incident_id,
            status=ExecutionStatus.SUCCEEDED,
            result=result_payload.model_dump(mode="json"),
            confidence=None,
            warnings=warnings,
            error=None,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
        )
