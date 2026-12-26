"""Standardized, validated contracts and redaction helpers for AegisOps agents."""

from datetime import datetime, timezone
import json
import re
from typing import Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agents.core.enums import (
    AgentType,
    ExecutionStatus,
    SUPPORTED_INPUT_SCHEMA_VERSIONS,
    SUPPORTED_OUTPUT_SCHEMA_VERSIONS,
)
from agents.core.exceptions import (
    AgentInputValidationError,
    UnsupportedSchemaVersionError,
)


_SENSITIVE_KEY_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "reset_token",
        "id_token",
        "api_key",
        "apikey",
        "authorization",
        "auth_header",
        "cookie",
        "set-cookie",
        "credential",
        "credentials",
        "private_key",
        "client_secret",
        "webhook_secret",
        "jwt",
        "ssn",
    }
)

_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbearer\s+[a-z0-9\-._~+/]+=*"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|password|secret|token)\s*[:=]\s*['\"]?[^\s'\";,]+"),
)

_REDACTED = "[REDACTED]"
_AGENT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SAFE_SOURCE_VALUES = frozenset(
    {
        "manual",
        "database",
        "alertmanager",
        "webhook",
        "simulation",
        "api",
        "system",
        "test",
    }
)


def utc_now() -> datetime:
    """Return a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized in _SENSITIVE_KEY_TOKENS:
        return True
    parts = [p for p in normalized.split("_") if p]
    return any(
        token in normalized
        for token in ("password", "secret", "api_key", "apikey", "private_key", "authorization", "cookie")
    ) or ("token" in parts)


def _redact_string(value: str) -> str:
    result = value
    for pattern in _SECRET_VALUE_PATTERNS:
        result = pattern.sub(_REDACTED, result)
    return result


def sanitize_payload(value: Any, *, max_depth: int = 8, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and secret-like string values without mutating input."""
    if _depth >= max_depth:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _is_sensitive_key(key_str):
                cleaned[key_str] = _REDACTED
            else:
                cleaned[key_str] = sanitize_payload(item, max_depth=max_depth, _depth=_depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [sanitize_payload(item, max_depth=max_depth, _depth=_depth + 1) for item in value]
    if isinstance(value, str):
        return _redact_string(value)
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _redact_string(str(value))


def validate_payload_size(
    payload: dict[str, Any],
    metadata: dict[str, Any],
    *,
    max_bytes: int,
) -> int:
    """Ensure combined JSON-serialized payload and metadata fit within max_bytes."""
    try:
        serialized = json.dumps(
            {"payload": payload, "metadata": metadata},
            separators=(",", ":"),
            default=str,
        )
    except (TypeError, ValueError) as exc:
        raise AgentInputValidationError("Input payload or metadata must be JSON-serializable.") from exc
    size = len(serialized.encode("utf-8"))
    if size > max_bytes:
        raise AgentInputValidationError(
            f"Agent request payload exceeds maximum allowed size of {max_bytes} bytes."
        )
    return size


def _ensure_utc(value: datetime | str) -> datetime:
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Timestamp must not be empty.")
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    else:
        parsed = value
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must be timezone-aware UTC.")
    return parsed.astimezone(timezone.utc)


def _validate_uuid_or_token(value: str, field_name: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    if len(cleaned) > 128:
        raise ValueError(f"{field_name} exceeds maximum length of 128 characters.")
    try:
        uuid.UUID(cleaned)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid UUID string.") from exc
    return cleaned


class AgentMetadata(BaseModel):
    """Stable, client-safe metadata describing a registered agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str
    name: str = Field(min_length=1, max_length=120)
    agent_type: AgentType
    description: str = Field(min_length=1, max_length=500)
    version: str = Field(min_length=1, max_length=32)
    enabled: bool = False
    capabilities: list[str] = Field(default_factory=list)
    input_schema_version: str = "1.0"
    output_schema_version: str = "1.0"
    foundation_stage: bool = True

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not _AGENT_ID_PATTERN.match(cleaned):
            raise ValueError("agent_id must match ^[a-z][a-z0-9_]{1,63}$")
        return cleaned

    @field_validator("input_schema_version")
    @classmethod
    def _validate_input_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_INPUT_SCHEMA_VERSIONS:
            raise UnsupportedSchemaVersionError(
                f"Unsupported input schema version '{value}'."
            )
        return value

    @field_validator("output_schema_version")
    @classmethod
    def _validate_output_schema_version(cls, value: str) -> str:
        if value not in SUPPORTED_OUTPUT_SCHEMA_VERSIONS:
            raise UnsupportedSchemaVersionError(
                f"Unsupported output schema version '{value}'."
            )
        return value


class AgentHealthReport(BaseModel):
    """Health and readiness report returned by an agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agent_id: str
    status: Literal["healthy", "degraded", "disabled"]
    ready: bool
    enabled: bool
    version: str
    details: dict[str, Any] = Field(default_factory=dict)


class AgentErrorDetail(BaseModel):
    """Safe, structured error object exposed in standardized outputs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: str = Field(min_length=1, max_length=80)
    message: str = Field(min_length=1, max_length=500)
    retryable: bool = False


class AgentInput(BaseModel):
    """Validated input contract accepted by all AegisOps agents."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    correlation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    incident_id: str = Field(min_length=1, max_length=128)
    source: str = "manual"
    requested_at: datetime = Field(default_factory=utc_now)
    payload: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _check_schema_version(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if cleaned not in SUPPORTED_INPUT_SCHEMA_VERSIONS:
            raise UnsupportedSchemaVersionError(
                f"Unsupported input schema version '{cleaned}'."
            )
        return cleaned

    @field_validator("request_id")
    @classmethod
    def _check_request_id(cls, value: str) -> str:
        return _validate_uuid_or_token(value, "request_id")

    @field_validator("correlation_id")
    @classmethod
    def _check_correlation_id(cls, value: str) -> str:
        return _validate_uuid_or_token(value, "correlation_id")

    @field_validator("incident_id")
    @classmethod
    def _check_incident_id(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned:
            raise ValueError("incident_id must not be empty.")
        if any(ch.isspace() for ch in cleaned):
            raise ValueError("incident_id must not contain whitespace.")
        return cleaned

    @field_validator("source")
    @classmethod
    def _check_source(cls, value: str) -> str:
        cleaned = (value or "").strip().lower()
        if cleaned not in _SAFE_SOURCE_VALUES:
            raise ValueError(
                f"source must be one of: {', '.join(sorted(_SAFE_SOURCE_VALUES))}"
            )
        return cleaned

    @field_validator("requested_at")
    @classmethod
    def _check_requested_at(cls, value: datetime | str) -> datetime:
        return _ensure_utc(value)


class AgentExecuteRequest(BaseModel):
    """HTTP API body for POST /api/agents/{agent_id}/execute.

    Trusted execution context fields (user_id, role, execution_id, etc.)
    are forbidden from client input.
    """

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    incident_id: str = Field(min_length=1, max_length=128)
    correlation_id: str | None = None
    source: str = "manual"
    requested_at: datetime | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("schema_version")
    @classmethod
    def _check_schema_version(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if cleaned not in SUPPORTED_INPUT_SCHEMA_VERSIONS:
            raise ValueError(f"Unsupported input schema version '{cleaned}'.")
        return cleaned

    @field_validator("correlation_id")
    @classmethod
    def _check_correlation_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_uuid_or_token(value, "correlation_id")

    @field_validator("incident_id")
    @classmethod
    def _check_incident_id(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("incident_id must be a non-empty identifier without whitespace.")
        return cleaned

    @field_validator("source")
    @classmethod
    def _check_source(cls, value: str) -> str:
        cleaned = (value or "").strip().lower()
        if cleaned not in _SAFE_SOURCE_VALUES:
            raise ValueError(
                f"source must be one of: {', '.join(sorted(_SAFE_SOURCE_VALUES))}"
            )
        return cleaned

    @field_validator("requested_at")
    @classmethod
    def _check_requested_at(cls, value: datetime | str | None) -> datetime | None:
        if value is None:
            return None
        return _ensure_utc(value)


class AgentOutput(BaseModel):
    """Standardized validated output contract returned by all AegisOps agents."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    execution_id: str
    agent_id: str
    agent_version: str
    incident_id: str
    status: ExecutionStatus
    result: dict[str, Any] = Field(default_factory=dict)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    warnings: list[str] = Field(default_factory=list)
    error: AgentErrorDetail | None = None
    started_at: datetime
    completed_at: datetime
    duration_ms: int = Field(ge=0)

    @field_validator("schema_version")
    @classmethod
    def _check_output_schema_version(cls, value: str) -> str:
        cleaned = (value or "").strip()
        if cleaned not in SUPPORTED_OUTPUT_SCHEMA_VERSIONS:
            raise UnsupportedSchemaVersionError(
                f"Unsupported output schema version '{cleaned}'."
            )
        return cleaned

    @field_validator("started_at", "completed_at")
    @classmethod
    def _check_timestamps(cls, value: datetime | str) -> datetime:
        return _ensure_utc(value)

    @field_validator("execution_id")
    @classmethod
    def _check_execution_id(cls, value: str) -> str:
        return _validate_uuid_or_token(value, "execution_id")
