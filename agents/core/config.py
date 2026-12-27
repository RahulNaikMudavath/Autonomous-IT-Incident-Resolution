"""Validated configuration snapshot for the shared agent foundation."""

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AgentFoundationConfig(BaseModel):
    """Runtime settings governing shared agent execution behavior."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agents_enabled: bool = True
    triage_agent_enabled: bool = True
    root_cause_analysis_enabled: bool = True
    execution_timeout_seconds: float = Field(default=30.0, gt=0.0, le=600.0)
    max_payload_bytes: int = Field(default=65536, ge=256, le=1048576)
    triage_classification_enabled: bool = True
    triage_classification_min_confidence: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_classification_high_confidence: float = Field(default=0.80, gt=0.0, le=1.0)
    triage_classification_min_margin: float = Field(default=0.10, ge=0.0, le=1.0)
    triage_assessment_enabled: bool = True
    triage_assessment_min_confidence: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_assessment_high_confidence: float = Field(default=0.80, gt=0.0, le=1.0)
    triage_assessment_min_evidence_coverage: float = Field(default=0.50, gt=0.0, le=1.0)
    triage_assessment_policy_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    triage_deduplication_enabled: bool = True
    triage_deduplication_policy_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    triage_deduplication_fingerprint_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    triage_deduplication_window_minutes: int = Field(default=30, ge=1, le=10080)
    triage_deduplication_active_window_minutes: int = Field(default=1440, ge=1, le=43200)
    triage_deduplication_clock_skew_seconds: int = Field(default=120, ge=0, le=3600)
    triage_deduplication_near_threshold: float = Field(default=0.90, gt=0.0, le=1.0)
    triage_deduplication_possible_threshold: float = Field(default=0.75, gt=0.0, le=1.0)
    triage_deduplication_min_margin: float = Field(default=0.05, ge=0.0, le=1.0)
    triage_deduplication_min_evidence_coverage: float = Field(default=0.70, gt=0.0, le=1.0)
    triage_deduplication_high_confidence: float = Field(default=0.85, gt=0.0, le=1.0)
    triage_deduplication_max_candidates: int = Field(default=100, ge=1, le=1000)
    triage_correlation_enabled: bool = True
    triage_correlation_policy_version: str = Field(default="1.1.0", min_length=1, max_length=32)
    triage_correlation_strong_window_minutes: int = Field(default=5, ge=1, le=10080)
    triage_correlation_window_minutes: int = Field(default=30, ge=1, le=10080)
    triage_correlation_extended_window_minutes: int = Field(default=120, ge=1, le=10080)
    triage_correlation_active_window_minutes: int = Field(default=1440, ge=1, le=43200)
    triage_correlation_clock_skew_seconds: int = Field(default=120, ge=0, le=3600)
    triage_correlation_strong_threshold: float = Field(default=0.80, gt=0.0, le=1.0)
    triage_correlation_possible_threshold: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_correlation_min_evidence_coverage: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_correlation_high_confidence: float = Field(default=0.85, gt=0.0, le=1.0)
    triage_correlation_medium_confidence: float = Field(default=0.65, gt=0.0, le=1.0)
    triage_correlation_max_candidates: int = Field(default=200, ge=1, le=2000)
    triage_correlation_max_graph_depth: int = Field(default=3, ge=1, le=10)
    triage_correlation_max_visited_nodes: int = Field(default=500, ge=1, le=5000)
    triage_correlation_max_group_size: int = Field(default=50, ge=2, le=500)
    triage_correlation_max_group_depth: int = Field(default=3, ge=1, le=10)
    triage_correlation_temporal_decay_minutes: float = Field(default=15.0, gt=0.0, le=10080.0)
    triage_correlation_min_dependency_reliability: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_correlation_min_topology_reliability: float = Field(default=0.60, gt=0.0, le=1.0)
    triage_correlation_max_verification_age_days: int = Field(default=30, ge=1, le=3650)
    triage_correlation_classification_cache_size: int = Field(default=2048, ge=0, le=50000)
    triage_correlation_classification_cache_ttl_seconds: int = Field(default=300, ge=1, le=86400)
    triage_correlation_diagnostics_enabled: bool = False
    triage_ai_enabled: bool = False
    triage_ai_provider: str = Field(default="gemini", min_length=1, max_length=32)
    triage_ai_model: str = Field(default="", max_length=120)
    triage_ai_timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    triage_ai_max_retries: int = Field(default=1, ge=0, le=3)
    triage_ai_min_confidence: float = Field(default=0.75, gt=0.0, le=1.0)
    triage_ai_max_candidates: int = Field(default=10, ge=1, le=25)
    triage_ai_max_context_chars: int = Field(default=12000, ge=1000, le=32000)
    triage_ai_fallback_enabled: bool = True

    @model_validator(mode="after")
    def _validate_classification_thresholds(self) -> "AgentFoundationConfig":
        if self.triage_classification_high_confidence < self.triage_classification_min_confidence:
            raise ValueError(
                "triage_classification_high_confidence must be >= triage_classification_min_confidence."
            )
        if self.triage_assessment_high_confidence < self.triage_assessment_min_confidence:
            raise ValueError(
                "triage_assessment_high_confidence must be >= triage_assessment_min_confidence."
            )
        if self.triage_deduplication_possible_threshold > self.triage_deduplication_near_threshold:
            raise ValueError(
                "triage_deduplication_possible_threshold must be <= triage_deduplication_near_threshold."
            )
        if self.triage_deduplication_active_window_minutes < self.triage_deduplication_window_minutes:
            raise ValueError(
                "triage_deduplication_active_window_minutes must be >= triage_deduplication_window_minutes."
            )
        if self.triage_correlation_possible_threshold > self.triage_correlation_strong_threshold:
            raise ValueError(
                "triage_correlation_possible_threshold must be <= triage_correlation_strong_threshold."
            )
        if self.triage_correlation_medium_confidence > self.triage_correlation_high_confidence:
            raise ValueError(
                "triage_correlation_medium_confidence must be <= triage_correlation_high_confidence."
            )
        if not (
            self.triage_correlation_strong_window_minutes
            <= self.triage_correlation_window_minutes
            <= self.triage_correlation_extended_window_minutes
            <= self.triage_correlation_active_window_minutes
        ):
            raise ValueError(
                "correlation windows must satisfy strong <= standard <= extended <= active."
            )
        return self

    def is_agent_enabled(self, agent_id: str) -> bool:
        """Return whether agent execution is enabled globally and for the specific agent."""
        if not self.agents_enabled:
            return False
        if agent_id == "triage_correlation":
            return self.triage_agent_enabled
        if agent_id == "root_cause_analysis":
            return self.root_cause_analysis_enabled
        return False

    def safe_snapshot(self) -> dict[str, bool | float | int | str]:
        """Return a non-secret summary suitable for execution context and logs."""
        return {
            "agents_enabled": self.agents_enabled,
            "triage_agent_enabled": self.triage_agent_enabled,
            "root_cause_analysis_enabled": self.root_cause_analysis_enabled,
            "execution_timeout_seconds": self.execution_timeout_seconds,
            "max_payload_bytes": self.max_payload_bytes,
            "triage_classification_enabled": self.triage_classification_enabled,
            "triage_classification_min_confidence": self.triage_classification_min_confidence,
            "triage_classification_high_confidence": self.triage_classification_high_confidence,
            "triage_classification_min_margin": self.triage_classification_min_margin,
            "triage_assessment_enabled": self.triage_assessment_enabled,
            "triage_assessment_min_confidence": self.triage_assessment_min_confidence,
            "triage_assessment_high_confidence": self.triage_assessment_high_confidence,
            "triage_assessment_min_evidence_coverage": self.triage_assessment_min_evidence_coverage,
            "triage_assessment_policy_version": self.triage_assessment_policy_version,
            "triage_deduplication_enabled": self.triage_deduplication_enabled,
            "triage_deduplication_policy_version": self.triage_deduplication_policy_version,
            "triage_deduplication_fingerprint_version": self.triage_deduplication_fingerprint_version,
            "triage_deduplication_window_minutes": self.triage_deduplication_window_minutes,
            "triage_deduplication_active_window_minutes": self.triage_deduplication_active_window_minutes,
            "triage_deduplication_clock_skew_seconds": self.triage_deduplication_clock_skew_seconds,
            "triage_deduplication_near_threshold": self.triage_deduplication_near_threshold,
            "triage_deduplication_possible_threshold": self.triage_deduplication_possible_threshold,
            "triage_deduplication_min_margin": self.triage_deduplication_min_margin,
            "triage_deduplication_min_evidence_coverage": self.triage_deduplication_min_evidence_coverage,
            "triage_deduplication_high_confidence": self.triage_deduplication_high_confidence,
            "triage_deduplication_max_candidates": self.triage_deduplication_max_candidates,
            "triage_correlation_enabled": self.triage_correlation_enabled,
            "triage_correlation_policy_version": self.triage_correlation_policy_version,
            "triage_correlation_strong_window_minutes": self.triage_correlation_strong_window_minutes,
            "triage_correlation_window_minutes": self.triage_correlation_window_minutes,
            "triage_correlation_extended_window_minutes": self.triage_correlation_extended_window_minutes,
            "triage_correlation_active_window_minutes": self.triage_correlation_active_window_minutes,
            "triage_correlation_clock_skew_seconds": self.triage_correlation_clock_skew_seconds,
            "triage_correlation_strong_threshold": self.triage_correlation_strong_threshold,
            "triage_correlation_possible_threshold": self.triage_correlation_possible_threshold,
            "triage_correlation_min_evidence_coverage": self.triage_correlation_min_evidence_coverage,
            "triage_correlation_high_confidence": self.triage_correlation_high_confidence,
            "triage_correlation_medium_confidence": self.triage_correlation_medium_confidence,
            "triage_correlation_max_candidates": self.triage_correlation_max_candidates,
            "triage_correlation_max_graph_depth": self.triage_correlation_max_graph_depth,
            "triage_correlation_max_visited_nodes": self.triage_correlation_max_visited_nodes,
            "triage_correlation_max_group_size": self.triage_correlation_max_group_size,
            "triage_correlation_max_group_depth": self.triage_correlation_max_group_depth,
            "triage_correlation_temporal_decay_minutes": self.triage_correlation_temporal_decay_minutes,
            "triage_correlation_min_dependency_reliability": self.triage_correlation_min_dependency_reliability,
            "triage_correlation_min_topology_reliability": self.triage_correlation_min_topology_reliability,
            "triage_correlation_max_verification_age_days": self.triage_correlation_max_verification_age_days,
            "triage_correlation_classification_cache_size": self.triage_correlation_classification_cache_size,
            "triage_correlation_classification_cache_ttl_seconds": self.triage_correlation_classification_cache_ttl_seconds,
            "triage_correlation_diagnostics_enabled": self.triage_correlation_diagnostics_enabled,
            "triage_ai_enabled": self.triage_ai_enabled,
            "triage_ai_provider": self.triage_ai_provider,
            "triage_ai_model": self.triage_ai_model,
            "triage_ai_timeout_seconds": self.triage_ai_timeout_seconds,
            "triage_ai_max_retries": self.triage_ai_max_retries,
            "triage_ai_min_confidence": self.triage_ai_min_confidence,
            "triage_ai_max_candidates": self.triage_ai_max_candidates,
            "triage_ai_max_context_chars": self.triage_ai_max_context_chars,
            "triage_ai_fallback_enabled": self.triage_ai_fallback_enabled,
        }


def load_agent_config() -> AgentFoundationConfig:
    """Build a validated AgentFoundationConfig from AegisOps application settings."""
    from backend.app.config import settings

    return AgentFoundationConfig(
        agents_enabled=bool(settings.agents_enabled),
        triage_agent_enabled=bool(settings.triage_agent_enabled),
        root_cause_analysis_enabled=bool(settings.root_cause_analysis_enabled),
        execution_timeout_seconds=float(settings.agent_execution_timeout_seconds),
        max_payload_bytes=int(settings.agent_max_payload_bytes),
        triage_classification_enabled=bool(settings.triage_classification_enabled),
        triage_classification_min_confidence=float(settings.triage_classification_min_confidence),
        triage_classification_high_confidence=float(settings.triage_classification_high_confidence),
        triage_classification_min_margin=float(settings.triage_classification_min_margin),
        triage_assessment_enabled=bool(settings.triage_assessment_enabled),
        triage_assessment_min_confidence=float(settings.triage_assessment_min_confidence),
        triage_assessment_high_confidence=float(settings.triage_assessment_high_confidence),
        triage_assessment_min_evidence_coverage=float(settings.triage_assessment_min_evidence_coverage),
        triage_assessment_policy_version=str(settings.triage_assessment_policy_version),
        triage_deduplication_enabled=bool(settings.triage_deduplication_enabled),
        triage_deduplication_policy_version=str(settings.triage_deduplication_policy_version),
        triage_deduplication_fingerprint_version=str(settings.triage_deduplication_fingerprint_version),
        triage_deduplication_window_minutes=int(settings.triage_deduplication_window_minutes),
        triage_deduplication_active_window_minutes=int(settings.triage_deduplication_active_window_minutes),
        triage_deduplication_clock_skew_seconds=int(settings.triage_deduplication_clock_skew_seconds),
        triage_deduplication_near_threshold=float(settings.triage_deduplication_near_threshold),
        triage_deduplication_possible_threshold=float(settings.triage_deduplication_possible_threshold),
        triage_deduplication_min_margin=float(settings.triage_deduplication_min_margin),
        triage_deduplication_min_evidence_coverage=float(settings.triage_deduplication_min_evidence_coverage),
        triage_deduplication_high_confidence=float(settings.triage_deduplication_high_confidence),
        triage_deduplication_max_candidates=int(settings.triage_deduplication_max_candidates),
        triage_correlation_enabled=bool(settings.triage_correlation_enabled),
        triage_correlation_policy_version=str(settings.triage_correlation_policy_version),
        triage_correlation_strong_window_minutes=int(settings.triage_correlation_strong_window_minutes),
        triage_correlation_window_minutes=int(settings.triage_correlation_window_minutes),
        triage_correlation_extended_window_minutes=int(settings.triage_correlation_extended_window_minutes),
        triage_correlation_active_window_minutes=int(settings.triage_correlation_active_window_minutes),
        triage_correlation_clock_skew_seconds=int(settings.triage_correlation_clock_skew_seconds),
        triage_correlation_strong_threshold=float(settings.triage_correlation_strong_threshold),
        triage_correlation_possible_threshold=float(settings.triage_correlation_possible_threshold),
        triage_correlation_min_evidence_coverage=float(settings.triage_correlation_min_evidence_coverage),
        triage_correlation_high_confidence=float(settings.triage_correlation_high_confidence),
        triage_correlation_medium_confidence=float(settings.triage_correlation_medium_confidence),
        triage_correlation_max_candidates=int(settings.triage_correlation_max_candidates),
        triage_correlation_max_graph_depth=int(settings.triage_correlation_max_graph_depth),
        triage_correlation_max_visited_nodes=int(settings.triage_correlation_max_visited_nodes),
        triage_correlation_max_group_size=int(settings.triage_correlation_max_group_size),
        triage_correlation_max_group_depth=int(settings.triage_correlation_max_group_depth),
        triage_correlation_temporal_decay_minutes=float(settings.triage_correlation_temporal_decay_minutes),
        triage_correlation_min_dependency_reliability=float(settings.triage_correlation_min_dependency_reliability),
        triage_correlation_min_topology_reliability=float(settings.triage_correlation_min_topology_reliability),
        triage_correlation_max_verification_age_days=int(settings.triage_correlation_max_verification_age_days),
        triage_correlation_classification_cache_size=int(settings.triage_correlation_classification_cache_size),
        triage_correlation_classification_cache_ttl_seconds=int(settings.triage_correlation_classification_cache_ttl_seconds),
        triage_correlation_diagnostics_enabled=bool(settings.triage_correlation_diagnostics_enabled),
        triage_ai_enabled=bool(settings.triage_ai_enabled),
        triage_ai_provider=str(settings.triage_ai_provider),
        triage_ai_model=str(settings.triage_ai_model),
        triage_ai_timeout_seconds=float(settings.triage_ai_timeout_seconds),
        triage_ai_max_retries=int(settings.triage_ai_max_retries),
        triage_ai_min_confidence=float(settings.triage_ai_min_confidence),
        triage_ai_max_candidates=int(settings.triage_ai_max_candidates),
        triage_ai_max_context_chars=int(settings.triage_ai_max_context_chars),
        triage_ai_fallback_enabled=bool(settings.triage_ai_fallback_enabled),
    )
