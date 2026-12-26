"""Agent 01 — Triage & Correlation Agent (Step 1.1 foundation skeleton)."""

from datetime import datetime, timezone
import time

from pydantic import ValidationError

from agents.core.base import BaseAgent
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentMetadata, AgentOutput
from agents.core.enums import AgentType, ExecutionStatus
from agents.core.exceptions import AgentInputValidationError
from agents.triage.schemas import TriageInputPayload, TriageResultPayload


class TriageCorrelationAgent(BaseAgent):
    """Foundation-stage implementation for Agent 01.

    Validates incident inputs and returns a standardized placeholder result
    explicitly indicating that advanced triage, classification, severity
    scoring, deduplication, and correlation are not yet implemented.
    """

    AGENT_ID = "triage_correlation"
    AGENT_NAME = "Triage & Correlation Agent"
    AGENT_VERSION = "0.1.0"
    DESCRIPTION = (
        "Validates incident inputs and provides the foundation for incident "
        "triage and correlation."
    )
    CAPABILITIES = ("input_validation", "execution_tracking")

    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id=self.AGENT_ID,
            name=self.AGENT_NAME,
            agent_type=AgentType.TRIAGE,
            description=self.DESCRIPTION,
            version=self.AGENT_VERSION,
            enabled=True,
            capabilities=list(self.CAPABILITIES),
            input_schema_version="1.0",
            output_schema_version="1.0",
            foundation_stage=True,
        )

    def validate_input(self, agent_input: AgentInput) -> AgentInput:
        base_validated = super().validate_input(agent_input)
        try:
            payload = TriageInputPayload.model_validate(base_validated.payload)
        except ValidationError as exc:
            first_error = exc.errors()[0] if exc.errors() else {}
            loc = ".".join(str(p) for p in first_error.get("loc", ()))
            msg = first_error.get("msg", "Invalid triage input payload.")
            detail = f"{loc}: {msg}" if loc else msg
            raise AgentInputValidationError(f"Invalid triage input payload: {detail}") from exc
        return base_validated.model_copy(update={"payload": payload.model_dump(exclude_none=True)})

    def execute(
        self,
        agent_input: AgentInput,
        context: AgentExecutionContext,
    ) -> AgentOutput:
        # Defense-in-depth: validate even if execute() is invoked directly in unit tests.
        validated_input = self.validate_input(agent_input)
        mono_start = time.monotonic()
        started_at = context.started_at

        result_payload = TriageResultPayload(
            input_validated=bool(validated_input.payload),
            triage_status="not_implemented",
            classification=None,
            severity=None,
            priority=None,
            correlated_incident_ids=[],
        )

        completed_at = datetime.now(timezone.utc)
        if completed_at < started_at:
            completed_at = started_at
        duration_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))

        return AgentOutput(
            schema_version="1.0",
            execution_id=context.execution_id,
            agent_id=self.AGENT_ID,
            agent_version=self.AGENT_VERSION,
            incident_id=context.incident_id,
            status=ExecutionStatus.SUCCEEDED,
            result=result_payload.model_dump(),
            confidence=None,
            warnings=["Advanced triage capabilities are not implemented."],
            error=None,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
        )
