"""Validated configuration snapshot for the shared agent foundation."""

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AgentFoundationConfig(BaseModel):
    """Runtime settings governing shared agent execution behavior."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agents_enabled: bool = True
    triage_agent_enabled: bool = True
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
        return self

    def is_agent_enabled(self, agent_id: str) -> bool:
        """Return whether agent execution is enabled globally and for the specific agent."""
        if not self.agents_enabled:
            return False
        if agent_id == "triage_correlation":
            return self.triage_agent_enabled
        return False

    def safe_snapshot(self) -> dict[str, bool | float | int | str]:
        """Return a non-secret summary suitable for execution context and logs."""
        return {
            "agents_enabled": self.agents_enabled,
            "triage_agent_enabled": self.triage_agent_enabled,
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
        }


def load_agent_config() -> AgentFoundationConfig:
    """Build a validated AgentFoundationConfig from AegisOps application settings."""
    from backend.app.config import settings

    return AgentFoundationConfig(
        agents_enabled=bool(settings.agents_enabled),
        triage_agent_enabled=bool(settings.triage_agent_enabled),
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
    )
