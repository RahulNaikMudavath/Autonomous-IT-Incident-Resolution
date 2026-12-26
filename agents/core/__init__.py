"""Core abstractions, contracts, registry, and execution primitives for AegisOps agents."""

from agents.core.base import BaseAgent
from agents.core.config import AgentFoundationConfig, load_agent_config
from agents.core.context import AgentExecutionContext
from agents.core.contracts import (
    AgentErrorDetail,
    AgentExecuteRequest,
    AgentHealthReport,
    AgentInput,
    AgentMetadata,
    AgentOutput,
    sanitize_payload,
    validate_payload_size,
)
from agents.core.enums import (
    ALLOWED_TRANSITIONS,
    SUPPORTED_INPUT_SCHEMA_VERSIONS,
    SUPPORTED_OUTPUT_SCHEMA_VERSIONS,
    TERMINAL_STATUSES,
    AgentType,
    ExecutionStatus,
    validate_status_transition,
)
from agents.core.exceptions import (
    AgentAuthorizationError,
    AgentConfigurationError,
    AgentDisabledError,
    AgentError,
    AgentExecutionConflictError,
    AgentExecutionError,
    AgentIncidentNotFoundError,
    AgentInputValidationError,
    AgentNotFoundError,
    AgentOutputValidationError,
    AgentTimeoutError,
    DuplicateAgentRegistrationError,
    InvalidStateTransitionError,
    UnsupportedSchemaVersionError,
)
from agents.core.executor import AgentExecutor, ExecutionAttemptResult
from agents.core.registry import AgentRegistry, agent_registry, initialize_agent_registry

__all__ = [
    "ALLOWED_TRANSITIONS",
    "AgentAuthorizationError",
    "AgentConfigurationError",
    "AgentDisabledError",
    "AgentError",
    "AgentErrorDetail",
    "AgentExecuteRequest",
    "AgentExecutionConflictError",
    "AgentExecutionContext",
    "AgentExecutionError",
    "AgentExecutor",
    "AgentFoundationConfig",
    "AgentHealthReport",
    "AgentIncidentNotFoundError",
    "AgentInput",
    "AgentInputValidationError",
    "AgentMetadata",
    "AgentNotFoundError",
    "AgentOutput",
    "AgentOutputValidationError",
    "AgentRegistry",
    "AgentTimeoutError",
    "AgentType",
    "BaseAgent",
    "DuplicateAgentRegistrationError",
    "ExecutionAttemptResult",
    "ExecutionStatus",
    "InvalidStateTransitionError",
    "SUPPORTED_INPUT_SCHEMA_VERSIONS",
    "SUPPORTED_OUTPUT_SCHEMA_VERSIONS",
    "TERMINAL_STATUSES",
    "UnsupportedSchemaVersionError",
    "agent_registry",
    "initialize_agent_registry",
    "load_agent_config",
    "sanitize_payload",
    "validate_payload_size",
    "validate_status_transition",
]
