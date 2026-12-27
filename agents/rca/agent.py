"""Agent 02 — Root Cause Analysis Agent (rule-based Phase 1 implementation)."""

from datetime import datetime, timezone
import time
from typing import Any

from pydantic import ValidationError

from agents.core.base import BaseAgent
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentMetadata, AgentOutput
from agents.core.enums import AgentType, ExecutionStatus
from agents.core.exceptions import AgentInputValidationError
from agents.rca.rules import RCARuleEngine
from agents.rca.schemas import RCAInputPayload
from agents.repositories.execution_repository import AgentExecutionRepository


_FAILED_UPSTREAM_STATUSES: frozenset[str] = frozenset({"FAILED", "TIMED_OUT", "CANCELLED"})


class RootCauseAnalysisAgent(BaseAgent):
    """Phase 1 rule-based Root Cause Analysis Agent (Agent 02).

    Consumes incident details and actual Agent 01 output to produce a
    deterministic, explainable probable root cause, heuristic confidence
    label, supporting evidence derived strictly from actual input, and
    recommended manual investigation actions.
    """

    AGENT_ID = "root_cause_analysis"
    AGENT_NAME = "Root Cause Analysis Agent"
    AGENT_VERSION = "0.1.0"
    DESCRIPTION = (
        "Performs deterministic, rule-based root cause analysis using incident details "
        "and actual Agent 01 triage and correlation output."
    )
    CAPABILITIES = (
        "input_validation",
        "execution_tracking",
        "rule_based_rca",
        "root_cause_analysis",
        "heuristic_confidence",
        "evidence_extraction",
        "investigation_recommendations",
    )

    def __init__(
        self,
        *,
        rule_engine: RCARuleEngine | None = None,
        repository: AgentExecutionRepository | None = None,
    ) -> None:
        self.rule_engine = rule_engine if rule_engine is not None else RCARuleEngine()
        self.repository = repository if repository is not None else AgentExecutionRepository()

    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id=self.AGENT_ID,
            name=self.AGENT_NAME,
            agent_type=AgentType.RCA,
            description=self.DESCRIPTION,
            version=self.AGENT_VERSION,
            enabled=True,
            capabilities=list(self.CAPABILITIES),
            input_schema_version="1.0",
            output_schema_version="1.0",
            foundation_stage=False,
        )

    def validate_input(self, agent_input: AgentInput) -> AgentInput:
        base_validated = super().validate_input(agent_input)
        try:
            payload = RCAInputPayload.model_validate(base_validated.payload)
        except ValidationError as exc:
            first_error = exc.errors()[0] if exc.errors() else {}
            loc = ".".join(str(p) for p in first_error.get("loc", ()))
            msg = first_error.get("msg", "Invalid RCA input payload.")
            detail = f"{loc}: {msg}" if loc else msg
            raise AgentInputValidationError(f"Invalid RCA input payload: {detail}") from exc

        # If caller supplied an upstream Agent 01 output indicating failure, reject it.
        if isinstance(payload.upstream_output, dict):
            upstream_status = str(payload.upstream_output.get("status") or "").strip().upper()
            if upstream_status in _FAILED_UPSTREAM_STATUSES:
                raise AgentInputValidationError(
                    f"Cannot execute Root Cause Analysis because upstream Agent 01 status is '{upstream_status}'."
                )

        # Preserve caller fields cleanly without stripping upstream_output dictionaries.
        return base_validated.model_copy(
            update={"payload": payload.model_dump(exclude_none=False)}
        )

    def _load_db_incident(self, incident_id: str) -> dict[str, Any] | None:
        try:
            return self.repository.get_incident_by_id(incident_id)
        except Exception:
            return None

    def execute(
        self,
        agent_input: AgentInput,
        context: AgentExecutionContext,
    ) -> AgentOutput:
        validated_input = self.validate_input(agent_input)
        mono_start = time.monotonic()
        started_at = context.started_at

        payload = RCAInputPayload.model_validate(validated_input.payload)
        missing_optional: list[str] = []

        # Backfill missing incident attributes from DB only if available (read-only).
        db_incident = None
        if not payload.title or not payload.description or not payload.service or not payload.severity:
            db_incident = self._load_db_incident(context.incident_id)

        title = payload.title or (str(db_incident.get("title") or "").strip() if db_incident else "")
        description = payload.description or (
            str(db_incident.get("summary_text") or db_incident.get("title") or "").strip()
            if db_incident
            else ""
        )
        service = payload.service or (
            str(db_incident.get("service") or "").strip() or None if db_incident else None
        )
        severity = payload.severity or (
            str(db_incident.get("severity") or "").strip() or None if db_incident else None
        )

        # Extract Agent 01 classification & correlation strictly from actual upstream output.
        upstream_output = payload.upstream_output if isinstance(payload.upstream_output, dict) else None
        upstream_result: dict[str, Any] = {}
        if upstream_output is not None:
            raw_res = upstream_output.get("result")
            if isinstance(raw_res, dict):
                upstream_result = raw_res

        upstream_execution_id = payload.upstream_execution_id
        if not upstream_execution_id and upstream_output is not None:
            raw_eid = upstream_output.get("execution_id")
            if raw_eid:
                upstream_execution_id = str(raw_eid)

        upstream_agent_id = payload.upstream_agent_id
        if not upstream_agent_id and upstream_output is not None:
            raw_aid = upstream_output.get("agent_id")
            if raw_aid:
                upstream_agent_id = str(raw_aid)

        classification = payload.classification
        if classification is None and isinstance(upstream_result.get("classification"), dict):
            classification = upstream_result["classification"]

        correlation = payload.correlation
        if correlation is None and isinstance(upstream_result.get("correlation"), dict):
            correlation = upstream_result["correlation"]

        correlated_ids = list(payload.correlated_incident_ids)
        if not correlated_ids and isinstance(upstream_result.get("correlated_incident_ids"), list):
            correlated_ids = [str(cid) for cid in upstream_result["correlated_incident_ids"] if str(cid).strip()]

        if not title:
            missing_optional.append("title")
        if not description:
            missing_optional.append("description")
        if not service:
            missing_optional.append("service")
        if not severity:
            missing_optional.append("severity")
        if not upstream_execution_id:
            missing_optional.append("upstream_execution_id")
        if classification is None:
            missing_optional.append("classification")
        if correlation is None:
            missing_optional.append("correlation")

        # Require at least a title or description to analyze meaningfully.
        if not title and not description:
            raise AgentInputValidationError(
                "Root Cause Analysis requires at least an incident title or description."
            )

        rca_result = self.rule_engine.analyze(
            incident_id=context.incident_id,
            title=title or None,
            description=description or None,
            service=service,
            severity=severity,
            upstream_execution_id=upstream_execution_id,
            upstream_agent_id=upstream_agent_id,
            classification=classification,
            correlated_incident_ids=correlated_ids,
            missing_optional_fields=missing_optional,
        )

        warnings = [
            "Analysis uses deterministic Phase 1 rule-based reasoning; confidence is heuristic, not a calibrated probability.",
        ]
        if rca_result.category == "unknown":
            warnings.append(
                "Insufficient evidence to match a diagnostic rule; manual investigation is recommended."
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
            result=rca_result.model_dump(mode="json"),
            confidence=None,
            warnings=warnings,
            error=None,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
        )
