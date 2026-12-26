"""Strict schemas for Agent 01 — Triage & Correlation Agent (Step 1.1)."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TriageInputPayload(BaseModel):
    """Input payload accepted by the Step 1.1 Triage & Correlation skeleton."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=300)
    description: str = Field(min_length=1, max_length=8000)
    service: str | None = Field(default=None, max_length=128)
    severity_hint: Literal["Low", "Medium", "High", "Critical"] | None = None

    @field_validator("title", "description")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be blank.")
        return cleaned

    @field_validator("service")
    @classmethod
    def _strip_optional_service(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class TriageResultPayload(BaseModel):
    """Standardized result payload for Step 1.1 (no fabricated triage outputs)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    input_validated: bool = True
    triage_status: Literal["not_implemented"] = "not_implemented"
    classification: None = None
    severity: None = None
    priority: None = None
    correlated_incident_ids: list[str] = Field(default_factory=list)
