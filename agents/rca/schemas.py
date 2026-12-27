"""Strict, versioned schemas for Agent 02 — Root Cause Analysis Agent."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


ConfidenceLabel = Literal["low", "medium", "high"]
RCACategory = Literal[
    "cpu",
    "memory",
    "disk",
    "database",
    "network",
    "dns",
    "application",
    "authentication",
    "unknown",
]


class RCAInputPayload(BaseModel):
    """Input payload accepted by Agent 02.

    All fields except incident title and description are optional so missing
    telemetry, metadata, or optional Agent 01 sub-results never cause
    unnecessary execution failures.
    """

    model_config = ConfigDict(extra="ignore")

    incident_id: str | None = Field(default=None, max_length=128)
    title: str | None = Field(default=None, max_length=500)
    description: str | None = Field(default=None, max_length=16000)
    severity: str | None = Field(default=None, max_length=64)
    service: str | None = Field(default=None, max_length=255)
    metadata: dict[str, Any] = Field(default_factory=dict)

    # Upstream Agent 01 handoff fields
    upstream_execution_id: str | None = Field(default=None, max_length=128)
    upstream_agent_id: str | None = Field(default=None, max_length=64)
    upstream_output: dict[str, Any] | None = None
    classification: dict[str, Any] | None = None
    correlation: dict[str, Any] | None = None
    correlated_incident_ids: list[str] = Field(default_factory=list)
    ai_triage: dict[str, Any] | None = None

    @field_validator("incident_id", "title", "description", "severity", "service", "upstream_execution_id", "upstream_agent_id")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class RCAResultPayload(BaseModel):
    """Structured diagnostic result produced by Agent 02 (rule-based v0.1.0)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str = "root_cause_analysis"
    incident_id: str
    status: Literal["completed"] = "completed"
    analysis_method: Literal["rule_based"] = "rule_based"
    category: RCACategory
    matched_rule_id: str
    probable_root_cause: str
    confidence: ConfidenceLabel
    confidence_type: Literal["heuristic"] = "heuristic"
    confidence_note: str = (
        "Heuristic rule-based confidence label derived from keyword indicators "
        "and available Agent 01 classification; not a calibrated statistical probability."
    )
    evidence: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    requires_manual_verification: bool = True
    upstream_execution_id: str | None = None
    upstream_agent_id: str | None = None
    upstream_classification: dict[str, Any] | None = None
    upstream_correlated_incident_ids: list[str] = Field(default_factory=list)
    missing_optional_fields: list[str] = Field(default_factory=list)
