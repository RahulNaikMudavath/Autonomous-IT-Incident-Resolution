"""Trusted server-side execution context passed to AegisOps agents."""

from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AgentExecutionContext(BaseModel):
    """Immutable execution context constructed exclusively by the server."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str = Field(min_length=1, max_length=128)
    request_id: str = Field(min_length=1, max_length=128)
    correlation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=64)
    incident_id: str = Field(min_length=1, max_length=128)
    actor_id: str = Field(min_length=1, max_length=128)
    actor_identity: str = Field(min_length=1, max_length=255)
    actor_role: str = Field(min_length=1, max_length=32)
    started_at: datetime
    timeout_seconds: float = Field(gt=0.0, le=600.0)
    deadline_at: datetime
    tenant_id: str | None = None
    source: str = "manual"
    config_snapshot: dict[str, Any] = Field(default_factory=dict)

    @field_validator("started_at", "deadline_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("Context timestamps must be timezone-aware UTC.")
        return value.astimezone(timezone.utc)

    @classmethod
    def create(
        cls,
        *,
        execution_id: str,
        request_id: str,
        correlation_id: str,
        agent_id: str,
        incident_id: str,
        actor_id: str,
        actor_identity: str,
        actor_role: str,
        timeout_seconds: float,
        config_snapshot: dict[str, Any],
        source: str = "manual",
        tenant_id: str | None = None,
        started_at: datetime | None = None,
    ) -> "AgentExecutionContext":
        start = (started_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        deadline = start + timedelta(seconds=float(timeout_seconds))
        return cls(
            execution_id=execution_id,
            request_id=request_id,
            correlation_id=correlation_id,
            agent_id=agent_id,
            incident_id=incident_id,
            actor_id=actor_id,
            actor_identity=actor_identity,
            actor_role=actor_role.strip().upper(),
            started_at=start,
            timeout_seconds=float(timeout_seconds),
            deadline_at=deadline,
            tenant_id=tenant_id,
            source=source,
            config_snapshot=dict(config_snapshot),
        )
