"""Abstract BaseAgent contract for all AegisOps agents."""

from abc import ABC, abstractmethod

from agents.core.config import AgentFoundationConfig
from agents.core.context import AgentExecutionContext
from agents.core.contracts import (
    AgentHealthReport,
    AgentInput,
    AgentMetadata,
    AgentOutput,
)
from agents.core.exceptions import AgentOutputValidationError


class BaseAgent(ABC):
    """Reusable interface implemented by every agent in AegisOps.

    Uses synchronous execution to match the existing FastAPI + SQLite
    repository architecture without introducing unnecessary frameworks.
    """

    @abstractmethod
    def get_metadata(self) -> AgentMetadata:
        """Return stable agent identity and declared capabilities."""

    def validate_config(self, config: AgentFoundationConfig) -> None:
        """Validate runtime configuration relevant to this agent."""
        # Default implementation relies on AgentFoundationConfig Pydantic validation.
        if config.execution_timeout_seconds <= 0:
            raise ValueError("execution_timeout_seconds must be positive.")

    def validate_input(self, agent_input: AgentInput) -> AgentInput:
        """Validate input contract; subclasses should extend for payload validation."""
        return AgentInput.model_validate(agent_input.model_dump())

    @abstractmethod
    def execute(
        self,
        agent_input: AgentInput,
        context: AgentExecutionContext,
    ) -> AgentOutput:
        """Execute agent logic using validated input and trusted execution context."""

    def validate_output(
        self,
        output: AgentOutput,
        context: AgentExecutionContext,
    ) -> AgentOutput:
        """Validate output contract and verify alignment with trusted context."""
        validated = AgentOutput.model_validate(output.model_dump())
        meta = self.get_metadata()
        if validated.execution_id != context.execution_id:
            raise AgentOutputValidationError(
                "Agent output execution_id does not match execution context."
            )
        if validated.agent_id != meta.agent_id:
            raise AgentOutputValidationError(
                "Agent output agent_id does not match registered agent identity."
            )
        if validated.agent_version != meta.version:
            raise AgentOutputValidationError(
                "Agent output agent_version does not match registered agent version."
            )
        if validated.incident_id != context.incident_id:
            raise AgentOutputValidationError(
                "Agent output incident_id does not match execution context."
            )
        if validated.completed_at < validated.started_at:
            raise AgentOutputValidationError(
                "Agent output completed_at cannot precede started_at."
            )
        return validated

    def health_check(self, config: AgentFoundationConfig) -> AgentHealthReport:
        """Report agent readiness without exposing sensitive internal state."""
        meta = self.get_metadata()
        enabled = config.is_agent_enabled(meta.agent_id)
        try:
            self.validate_config(config)
            config_ok = True
        except Exception:
            config_ok = False

        if not config_ok:
            status = "degraded"
            ready = False
        elif not enabled:
            status = "disabled"
            ready = False
        else:
            status = "healthy"
            ready = True

        return AgentHealthReport(
            agent_id=meta.agent_id,
            status=status,
            ready=ready,
            enabled=enabled,
            version=meta.version,
            details={
                "foundation_stage": meta.foundation_stage,
                "config_valid": config_ok,
                "input_schema_version": meta.input_schema_version,
                "output_schema_version": meta.output_schema_version,
            },
        )
