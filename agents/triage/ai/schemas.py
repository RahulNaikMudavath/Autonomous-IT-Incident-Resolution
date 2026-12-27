"""Typed, strictly validated schemas for Agent 01 Step 1.7 AI-assisted triage."""

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


AI_TRIAGE_SCHEMA_VERSION = "1.0"

ALLOWED_RELATIONSHIP_TYPES: frozenset[str] = frozenset(
    {
        "similar_symptoms",
        "shared_service",
        "similar_error_pattern",
        "shared_infrastructure",
        "temporal_proximity",
        "dependency",
        "common_underlying_issue",
    }
)


class AIExecutionStatus(str, Enum):
    """Explicit outcome states for Step 1.7 AI-assisted triage."""

    DISABLED = "disabled"
    NOT_CONFIGURED = "not_configured"
    COMPLETED = "completed"
    TIMEOUT = "timeout"
    PROVIDER_ERROR = "provider_error"
    VALIDATION_FAILED = "validation_failed"
    LOW_CONFIDENCE = "low_confidence"
    FALLBACK_USED = "fallback_used"


class AIConfigSnapshot(BaseModel):
    """Non-secret runtime configuration snapshot for AI-assisted triage."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = False
    provider: str = "gemini"
    model: str = ""
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=120.0)
    max_retries: int = Field(default=1, ge=0, le=3)
    min_confidence: float = Field(default=0.75, gt=0.0, le=1.0)
    max_candidates: int = Field(default=10, ge=1, le=25)
    max_context_chars: int = Field(default=12000, ge=1000, le=32000)
    fallback_enabled: bool = True


class AIClassificationSuggestion(BaseModel):
    """Validated AI-suggested incident classification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: str = Field(min_length=1, max_length=64)
    subcategory: str | None = Field(default=None, max_length=80)
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=400)
    evidence_refs: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("reason must not be blank")
        return s


class AISeveritySuggestion(BaseModel):
    """Validated advisory AI severity assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    suggested_severity: str = Field(min_length=1, max_length=32)
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=400)
    impact_indicators: list[str] = Field(default_factory=list, max_length=10)
    missing_information: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("reason must not be blank")
        return s


class AICorrelationSuggestion(BaseModel):
    """Validated semantic correlation recommendation referencing a real candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str = Field(min_length=1, max_length=128)
    relationship: str = Field(min_length=1, max_length=64)
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str = Field(min_length=1, max_length=400)
    evidence_refs: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("reason must not be blank")
        return s


class AITriageRawResponse(BaseModel):
    """Strict schema validated directly against parsed LLM JSON output.

    extra='forbid' prevents smuggling chain-of-thought or arbitrary fields.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default=AI_TRIAGE_SCHEMA_VERSION, max_length=16)
    classification: AIClassificationSuggestion | None = None
    severity_assessment: AISeveritySuggestion | None = None
    summary: str = Field(default="", max_length=1200)
    correlated_incidents: list[AICorrelationSuggestion] = Field(default_factory=list, max_length=25)
    recommended_actions: list[str] = Field(default_factory=list, max_length=10)
    missing_information: list[str] = Field(default_factory=list, max_length=10)
    unverified_hypotheses: list[str] = Field(default_factory=list, max_length=6)
    requires_human_review: bool = False


class AITriageResult(BaseModel):
    """Final validated, auditable Step 1.7 AI-assisted triage output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = AI_TRIAGE_SCHEMA_VERSION
    ai_enabled: bool = False
    ai_assisted: bool = False
    ai_status: AIExecutionStatus
    provider: str | None = None
    model: str | None = None
    latency_ms: int | None = Field(default=None, ge=0)
    fallback_used: bool = False
    fallback_reason: str | None = None
    confidence_note: str = (
        "AI confidence scores are uncalibrated model estimates, not scientifically validated accuracy."
    )
    classification: AIClassificationSuggestion | None = None
    severity_assessment: AISeveritySuggestion | None = None
    summary: str | None = None
    correlated_incidents: list[AICorrelationSuggestion] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    unverified_hypotheses: list[str] = Field(default_factory=list)
    requires_human_review: bool = True
    review_reasons: list[str] = Field(default_factory=list)
    rejected_suggestions: list[str] = Field(default_factory=list)
    prompt_injection_signals: list[str] = Field(default_factory=list)
    context_summary: dict[str, Any] = Field(default_factory=dict)
    hybrid_decision: dict[str, Any] = Field(default_factory=dict)
    executed_at: str
    advisory_label: Literal["UNVERIFIED_AI_RECOMMENDATIONS"] = "UNVERIFIED_AI_RECOMMENDATIONS"
