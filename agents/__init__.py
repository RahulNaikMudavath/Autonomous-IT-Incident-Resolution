"""Shared multi-agent foundation for AegisOps."""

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
)
from agents.core.enums import (
    AgentType,
    ExecutionStatus,
    TERMINAL_STATUSES,
    validate_status_transition,
)
from agents.core.registry import AgentRegistry, agent_registry, initialize_agent_registry

__all__ = [
    "AgentErrorDetail",
    "AgentExecuteRequest",
    "AgentExecutionContext",
    "AgentFoundationConfig",
    "AgentHealthReport",
    "AgentInput",
    "AgentMetadata",
    "AgentOutput",
    "AgentRegistry",
    "AgentType",
    "BaseAgent",
    "ExecutionStatus",
    "TERMINAL_STATUSES",
    "agent_registry",
    "initialize_agent_registry",
    "load_agent_config",
    "sanitize_payload",
    "validate_status_transition",
]
