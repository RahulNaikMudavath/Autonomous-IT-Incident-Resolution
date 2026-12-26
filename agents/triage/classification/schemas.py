"""Versioned output and decision schemas for Step 1.3 Incident Classification."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agents.triage.classification.taxonomy import (
    TAXONOMY_VERSION,
    IncidentCategory,
    IncidentSubcategory,
    validate_taxonomy_pair,
)

CLASSIFICATION_SCHEMA_VERSION = "1.0"

ClassificationStatus = Literal[
    "CLASSIFIED",
    "UNKNOWN",
    "AMBIGUOUS",
    "DISABLED",
]

ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW", "NONE"]


class ClassificationEvidence(BaseModel):
    """Sanitized evidence item supporting a classification decision."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1, max_length=120)
    source_field: str = Field(min_length=1, max_length=120)
    matched_value: str = Field(min_length=1, max_length=300)
    contribution_score: float = Field(ge=0.0, le=100.0)
    specificity: str | None = Field(default=None, max_length=32)


class CandidateClassification(BaseModel):
    """Scored category/subcategory candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: IncidentCategory
    subcategory: IncidentSubcategory
    score: float = Field(ge=0.0, le=1.0)
    raw_score: float = Field(ge=0.0)
    supporting_rule_ids: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_pair(self) -> "CandidateClassification":
        validate_taxonomy_pair(self.category, self.subcategory)
        return self


class ClassificationResult(BaseModel):
    """Versioned, deterministic, explainable incident classification result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = CLASSIFICATION_SCHEMA_VERSION
    taxonomy_version: str = TAXONOMY_VERSION
    ruleset_version: str
    classification_status: ClassificationStatus
    category: IncidentCategory
    subcategory: IncidentSubcategory
    category_display_name: str
    subcategory_display_name: str
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_level: ConfidenceLevel
    candidate_classifications: list[CandidateClassification] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    evidence: list[ClassificationEvidence] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=1200)
    requires_human_review: bool
    warnings: list[str] = Field(default_factory=list)
    classified_at: str = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _validate_pair(self) -> "ClassificationResult":
        validate_taxonomy_pair(self.category, self.subcategory)
        return self
