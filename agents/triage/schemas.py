"""Strict, versioned schemas for Agent 01 — Triage & Correlation Agent (Step 1.2)."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


CanonicalIncidentSource = Literal[
    "database",
    "manual",
    "alertmanager",
    "webhook",
    "simulation",
]

ReportedSeverity = Literal["Low", "Medium", "High", "Critical"]

NORMALIZED_INCIDENT_SCHEMA_VERSION = "1.0"


class TriageInputPayload(BaseModel):
    """Input payload accepted for manual Agent 01 triage requests.

    Preserves Step 1.1 strictness (extra='forbid') while allowing optional
    normalization context fields.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=8000)
    service: str | None = Field(default=None, max_length=128)
    host: str | None = Field(default=None, max_length=255)
    environment: str | None = Field(default=None, max_length=64)
    alert_name: str | None = Field(default=None, max_length=200)
    source_event_id: str | None = Field(default=None, max_length=200)
    severity_hint: ReportedSeverity | None = None
    reported_severity: str | None = Field(default=None, max_length=64)
    status: str | None = Field(default=None, max_length=64)
    occurred_at: str | None = Field(default=None, max_length=64)
    labels: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    metrics: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("title", "description")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be blank.")
        return cleaned

    @field_validator("service", "host", "environment", "alert_name", "source_event_id", "reported_severity", "status", "occurred_at")
    @classmethod
    def _strip_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class NormalizedIncident(BaseModel):
    """Canonical, versioned normalized incident representation (Step 1.2)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = NORMALIZED_INCIDENT_SCHEMA_VERSION
    incident_id: str = Field(min_length=1, max_length=128)
    source: CanonicalIncidentSource
    source_event_id: str | None = None
    title: str = Field(min_length=1, max_length=500)
    description: str = Field(min_length=0, max_length=16000)
    service: str | None = None
    host: str | None = None
    environment: str | None = None
    alert_name: str | None = None
    reported_severity: ReportedSeverity | None = None
    status: str | None = None
    occurred_at: str | None = None
    received_at: str = Field(min_length=1, max_length=64)
    labels: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)
    metrics: list[dict[str, Any]] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    missing_fields: list[str] = Field(default_factory=list)
    normalization_warnings: list[str] = Field(default_factory=list)


class TriageResultPayload(BaseModel):
    """Standardized result payload for Step 1.6 (backward-compatible with 1.1–1.5)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    input_validated: bool = True
    normalization_status: Literal["succeeded", "partial", "failed"] = "succeeded"
    normalized_incident: NormalizedIncident | None = None
    normalization_warnings: list[str] = Field(default_factory=list)
    triage_status: Literal["not_implemented"] = "not_implemented"
    classification: Any | None = None
    severity: str | None = None
    priority: str | None = None
    severity_priority_assessment: dict[str, Any] | None = None
    deduplication: dict[str, Any] | None = None
    correlation: dict[str, Any] | None = None
    correlated_incident_ids: list[str] = Field(default_factory=list)
    ai_triage: dict[str, Any] | None = None
