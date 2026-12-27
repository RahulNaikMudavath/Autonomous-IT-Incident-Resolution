"""Thread-safe central registry for AegisOps agents."""

import json
import logging
import threading
from typing import Callable

from agents.core.base import BaseAgent
from agents.core.config import AgentFoundationConfig
from agents.core.contracts import AgentMetadata
from agents.core.exceptions import (
    AgentNotFoundError,
    DuplicateAgentRegistrationError,
)

logger = logging.getLogger("aegisops.agents.registry")

RegistrationHook = Callable[[AgentMetadata], None]


class AgentRegistry:
    """Deterministic registry storing validated in-process BaseAgent instances.

    Does not support dynamic arbitrary code loading or client-side registration.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._agents: dict[str, BaseAgent] = {}

    def register(
        self,
        agent: BaseAgent,
        *,
        on_registered: RegistrationHook | None = None,
    ) -> AgentMetadata:
        meta = AgentMetadata.model_validate(agent.get_metadata().model_dump())
        with self._lock:
            if meta.agent_id in self._agents:
                raise DuplicateAgentRegistrationError(
                    f"Agent '{meta.agent_id}' is already registered."
                )
            self._agents[meta.agent_id] = agent

        logger.info(
            json.dumps(
                {
                    "event": "agent_registered",
                    "agent_id": meta.agent_id,
                    "agent_version": meta.version,
                    "agent_type": meta.agent_type.value,
                    "capabilities": list(meta.capabilities),
                }
            )
        )
        if on_registered is not None:
            on_registered(meta)
        return meta

    def get(self, agent_id: str) -> BaseAgent:
        key = (agent_id or "").strip()
        with self._lock:
            agent = self._agents.get(key)
        if agent is None:
            raise AgentNotFoundError(f"Unknown agent '{key}'.")
        return agent

    def contains(self, agent_id: str) -> bool:
        key = (agent_id or "").strip()
        with self._lock:
            return key in self._agents

    def list_agents(self) -> list[BaseAgent]:
        with self._lock:
            return [self._agents[k] for k in sorted(self._agents.keys())]

    def get_metadata(
        self,
        agent_id: str,
        config: AgentFoundationConfig | None = None,
    ) -> AgentMetadata:
        agent = self.get(agent_id)
        raw = agent.get_metadata()
        if config is None:
            return raw
        return raw.model_copy(update={"enabled": config.is_agent_enabled(raw.agent_id)})

    def list_metadata(
        self,
        config: AgentFoundationConfig | None = None,
    ) -> list[AgentMetadata]:
        items: list[AgentMetadata] = []
        for agent in self.list_agents():
            raw = agent.get_metadata()
            if config is not None:
                raw = raw.model_copy(update={"enabled": config.is_agent_enabled(raw.agent_id)})
            items.append(raw)
        return items

    def is_enabled(self, agent_id: str, config: AgentFoundationConfig) -> bool:
        _ = self.get(agent_id)  # Ensure unknown agent IDs raise AgentNotFoundError
        return config.is_agent_enabled(agent_id)

    def clear(self) -> None:
        """Remove all registrations (intended strictly for isolated unit tests)."""
        with self._lock:
            self._agents.clear()


agent_registry = AgentRegistry()


def initialize_agent_registry(
    registry: AgentRegistry | None = None,
    *,
    on_registered: RegistrationHook | None = None,
) -> AgentRegistry:
    """Idempotently register all built-in AegisOps agents in deterministic order."""
    from agents.rca.agent import RootCauseAnalysisAgent
    from agents.triage.agent import TriageCorrelationAgent

    target = registry if registry is not None else agent_registry
    if not target.contains("triage_correlation"):
        target.register(TriageCorrelationAgent(), on_registered=on_registered)
    if not target.contains("root_cause_analysis"):
        target.register(RootCauseAnalysisAgent(), on_registered=on_registered)
    return target
