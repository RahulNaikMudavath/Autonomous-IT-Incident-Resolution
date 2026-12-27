"""Declarative, validated classification rule definitions (no dynamic code execution)."""

from enum import Enum
import importlib
import re
from typing import Any, Literal

# Load private stdlib AST parser dynamically so static type checkers (which lack
# stubs for re._parser) do not report missing-module errors and Python 3.12+
# avoids sre_parse DeprecationWarning.
_re_parser: Any = importlib.import_module("re._parser")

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

MAX_REGEX_LENGTH = 200
_MAX_REGEX_NODES = 128
_MAX_GROUP_DEPTH = 3
_MAX_UNBOUNDED_REPEATS = 4
_MAX_FINITE_REPEAT = 32
_ALLOWED_ATOM_OPS = frozenset(
    {
        _re_parser.LITERAL,
        _re_parser.NOT_LITERAL,
        _re_parser.IN,
        _re_parser.CATEGORY,
    }
)


def _walk_regex_ast(
    parsed: Any,
    *,
    in_repeat: bool = False,
    group_depth: int = 0,
    state: dict[str, int],
) -> None:
    """Enforce a star-height-1, backtrack-safe regex grammar via stdlib AST."""
    if group_depth > _MAX_GROUP_DEPTH:
        raise ValueError(f"Regex nesting depth exceeds maximum of {_MAX_GROUP_DEPTH}.")

    prev_unbounded = False
    for op, av in parsed:
        state["nodes"] += 1
        if state["nodes"] > _MAX_REGEX_NODES:
            raise ValueError(f"Regex AST exceeds maximum node budget of {_MAX_REGEX_NODES}.")

        if op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
            if in_repeat:
                raise ValueError("Nested quantifiers are not allowed in classification regexes.")
            min_count, max_count, sub = av
            is_unbounded = max_count == _re_parser.MAXREPEAT
            if is_unbounded:
                state["unbounded"] += 1
                if state["unbounded"] > _MAX_UNBOUNDED_REPEATS:
                    raise ValueError(
                        f"Regex exceeds maximum of {_MAX_UNBOUNDED_REPEATS} unbounded quantifiers."
                    )
                if prev_unbounded:
                    raise ValueError("Adjacent unbounded quantifiers are not allowed.")
            elif max_count > _MAX_FINITE_REPEAT or min_count > _MAX_FINITE_REPEAT:
                raise ValueError(f"Finite quantifier bound exceeds maximum of {_MAX_FINITE_REPEAT}.")

            # Quantifiers may only wrap a single safe atom (never ANY, groups, or alternations).
            if len(sub) != 1 or sub[0][0] not in _ALLOWED_ATOM_OPS:
                raise ValueError(
                    "Quantifiers may only wrap a single literal, character class, or category atom."
                )
            _walk_regex_ast(sub, in_repeat=True, group_depth=group_depth, state=state)
            prev_unbounded = is_unbounded
            continue

        prev_unbounded = False

        if op == _re_parser.SUBPATTERN:
            if in_repeat:
                raise ValueError("Quantified groups are not allowed in classification regexes.")
            _group_id, _add_flags, _del_flags, sub = av
            if _add_flags or _del_flags:
                raise ValueError("Inline regex flag modifiers are not allowed.")
            _walk_regex_ast(sub, in_repeat=False, group_depth=group_depth + 1, state=state)
        elif op == _re_parser.BRANCH:
            if in_repeat:
                raise ValueError("Quantified alternations are not allowed in classification regexes.")
            _none, branches = av
            for branch in branches:
                _walk_regex_ast(branch, in_repeat=False, group_depth=group_depth, state=state)
        elif op in (
            _re_parser.LITERAL,
            _re_parser.NOT_LITERAL,
            _re_parser.IN,
            _re_parser.CATEGORY,
            _re_parser.AT,
            _re_parser.ANY,
        ):
            if op == _re_parser.ANY and in_repeat:
                raise ValueError("Quantified wildcard '.' is not allowed in classification regexes.")
        else:
            # Rejects GROUPREF, GROUPREF_EXISTS, ASSERT, ASSERT_NOT, POSSESSIVE_REPEAT, etc.
            raise ValueError(f"Unsupported regex construct '{op}' rejected for safety.")


def validate_safe_regex(pattern: str) -> str:
    """Validate regex syntax and restrict grammar to bounded, backtrack-safe constructs."""
    cleaned = (pattern or "").strip()
    if not cleaned:
        raise ValueError("Regex pattern must not be empty.")
    if len(cleaned) > MAX_REGEX_LENGTH:
        raise ValueError(f"Regex pattern exceeds maximum length of {MAX_REGEX_LENGTH}.")
    try:
        parsed = _re_parser.parse(cleaned)
    except re.error as exc:
        raise ValueError(f"Invalid regex pattern '{cleaned}': {exc}") from exc
    _walk_regex_ast(parsed, state={"nodes": 0, "unbounded": 0})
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
