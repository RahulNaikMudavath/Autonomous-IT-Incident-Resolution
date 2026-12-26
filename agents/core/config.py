"""Validated configuration snapshot for the shared agent foundation."""

from pydantic import BaseModel, ConfigDict, Field


class AgentFoundationConfig(BaseModel):
    """Runtime settings governing shared agent execution behavior."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agents_enabled: bool = True
    triage_agent_enabled: bool = True
    execution_timeout_seconds: float = Field(default=30.0, gt=0.0, le=600.0)
    max_payload_bytes: int = Field(default=65536, ge=256, le=1048576)

    def is_agent_enabled(self, agent_id: str) -> bool:
        """Return whether agent execution is enabled globally and for the specific agent."""
        if not self.agents_enabled:
            return False
        if agent_id == "triage_correlation":
            return self.triage_agent_enabled
        return False

    def safe_snapshot(self) -> dict[str, bool | float | int]:
        """Return a non-secret summary suitable for execution context and logs."""
        return {
            "agents_enabled": self.agents_enabled,
            "triage_agent_enabled": self.triage_agent_enabled,
            "execution_timeout_seconds": self.execution_timeout_seconds,
            "max_payload_bytes": self.max_payload_bytes,
        }


def load_agent_config() -> AgentFoundationConfig:
    """Build a validated AgentFoundationConfig from AegisOps application settings."""
    from backend.app.config import settings

    return AgentFoundationConfig(
        agents_enabled=bool(settings.agents_enabled),
        triage_agent_enabled=bool(settings.triage_agent_enabled),
        execution_timeout_seconds=float(settings.agent_execution_timeout_seconds),
        max_payload_bytes=int(settings.agent_max_payload_bytes),
    )
