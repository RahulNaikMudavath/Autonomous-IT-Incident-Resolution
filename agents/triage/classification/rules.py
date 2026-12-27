"""Declarative, validated classification rule definitions (no dynamic code execution)."""

from enum import Enum
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agents.triage.classification.taxonomy import (
    IncidentCategory,
    IncidentSubcategory,
    validate_taxonomy_pair,
)


class EvidenceSpecificity(str, Enum):
    """Typed evidence specificity hierarchy for deterministic classification."""

    GENERIC = "GENERIC"          # 5-15 pts; cannot stand alone
    CONTEXTUAL = "CONTEXTUAL"    # 5-10 pts; service/host/tech context only
    MODERATE = "MODERATE"        # 20-35 pts; diagnostic phrase needing corroboration
    HIGH = "HIGH"                # 60 pts; unambiguous diagnostic signature (standalone at MEDIUM)
    DEFINITIVE = "DEFINITIVE"    # 65 pts; explicit error/quantitative signature (standalone at MEDIUM)


_LEGACY_SPECIFICITY_MAP: dict[str, EvidenceSpecificity] = {
    "standard": EvidenceSpecificity.MODERATE,
    "specific": EvidenceSpecificity.HIGH,
    "generic": EvidenceSpecificity.GENERIC,
    "contextual": EvidenceSpecificity.CONTEXTUAL,
    "moderate": EvidenceSpecificity.MODERATE,
    "high": EvidenceSpecificity.HIGH,
    "definitive": EvidenceSpecificity.DEFINITIVE,
}


MatchKind = Literal[
    "exact_alert_name",
    "phrase",
    "keyword",
    "regex",
    "field_equals",
    "field_contains",
    "metric_threshold",
    "quantitative_text",
    "http_status",
]

FieldBucket = Literal[
    "alert_name",
    "title",
    "description",
    "logs",
    "metrics",
    "labels_annotations",
    "context",
]

ComparisonOp = Literal["gt", "gte", "lt", "lte", "eq"]

_UNSAFE_REGEX_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Nested quantifiers such as (a+)+, (.*)*, (\w+)+, (a{2,})+
    re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]"),
    # Overlapping unbounded wildcards like .*\s*.* or .*.*
    re.compile(r"\.\*(?:\\[sSwWdD][*+?]|\s)*\.\*"),
    # Backreferences (can cause exponential backtracking)
    re.compile(r"\\[1-9]"),
)

MAX_REGEX_LENGTH = 200


def validate_safe_regex(pattern: str) -> str:
    """Validate regex length, syntax, and absence of obvious ReDoS patterns."""
    cleaned = (pattern or "").strip()
    if not cleaned:
        raise ValueError("Regex pattern must not be empty.")
    if len(cleaned) > MAX_REGEX_LENGTH:
        raise ValueError(f"Regex pattern exceeds maximum length of {MAX_REGEX_LENGTH}.")
    for unsafe in _UNSAFE_REGEX_PATTERNS:
        if unsafe.search(cleaned):
            raise ValueError(f"Unsafe regex construct rejected: '{cleaned}'")
    try:
        re.compile(cleaned, re.IGNORECASE | re.UNICODE)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern '{cleaned}': {exc}") from exc
    return cleaned


class MatchCondition(BaseModel):
    """Single declarative matching condition (never executes arbitrary code)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: MatchKind
    value: str = Field(default="", max_length=200)
    field: str | None = Field(default=None, max_length=64)
    fields: tuple[FieldBucket, ...] = ()
    operator: ComparisonOp | None = None
    threshold: float | None = None
    metric_unit: str | None = Field(default=None, max_length=32)
    weight_override: float | None = Field(default=None, ge=0.0, le=100.0)
    signal_group: str | None = Field(default=None, max_length=80)
    specificity: EvidenceSpecificity = EvidenceSpecificity.MODERATE

    @field_validator("specificity", mode="before")
    @classmethod
    def _normalize_specificity(cls, value: EvidenceSpecificity | str) -> EvidenceSpecificity:
        if isinstance(value, EvidenceSpecificity):
            return value
        key = str(value).strip().lower()
        if key in _LEGACY_SPECIFICITY_MAP:
            return _LEGACY_SPECIFICITY_MAP[key]
        raise ValueError(f"Unsupported evidence specificity '{value}'.")

    @model_validator(mode="after")
    def _validate_condition(self) -> "MatchCondition":
        if self.kind == "regex":
            validate_safe_regex(self.value)
        elif self.kind in ("metric_threshold", "quantitative_text"):
            if self.threshold is None or self.operator is None or not self.value.strip():
                raise ValueError(
                    f"{self.kind} requires 'value' (metric/quantity kind), 'operator', and 'threshold'."
                )
        elif self.kind == "http_status":
            if not self.value.strip():
                raise ValueError("http_status requires 'value' (e.g., '5xx', '502', '4xx').")
        elif self.kind in ("field_equals", "field_contains"):
            if not self.field or not self.value.strip():
                raise ValueError(f"{self.kind} requires 'field' and 'value'.")
        else:
            if not self.value.strip():
                raise ValueError(f"Condition kind '{self.kind}' requires a non-empty 'value'.")
        return self


class ClassificationRule(BaseModel):
    """Declarative classification rule belonging to a single taxonomy pair."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=2, max_length=120)
    rule_version: str = Field(default="1.0.0", min_length=1, max_length=32)
    rule_name: str = Field(min_length=2, max_length=200)
    category: IncidentCategory
    subcategory: IncidentSubcategory
    description: str = Field(min_length=2, max_length=500)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=1000)
    applicable_fields: tuple[FieldBucket, ...] = (
        "alert_name",
        "title",
        "description",
        "logs",
        "metrics",
        "labels_annotations",
        "context",
    )
    all_conditions: tuple[MatchCondition, ...] = ()
    any_conditions: tuple[MatchCondition, ...] = ()
    exclusion_conditions: tuple[MatchCondition, ...] = ()
    evidence_weight: float | None = Field(default=None, ge=0.0, le=100.0)
    standalone_capable: bool = False
    explanation_template: str = Field(min_length=5, max_length=400)

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not re.match(r"^[A-Z0-9][A-Z0-9_.\-]{1,119}$", cleaned):
            raise ValueError("rule_id must contain uppercase letters, digits, '_', '-', or '.'.")
        return cleaned

    @model_validator(mode="after")
    def _validate_rule(self) -> "ClassificationRule":
        validate_taxonomy_pair(self.category, self.subcategory)
        if not self.all_conditions and not self.any_conditions:
            raise ValueError("Rule must define at least one condition in all_conditions or any_conditions.")
        if self.category == IncidentCategory.UNKNOWN:
            raise ValueError("Classification rules must not target the UNKNOWN category.")
        return self
