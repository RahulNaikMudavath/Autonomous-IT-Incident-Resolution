"""Unit tests for the shared AegisOps agent foundation and Agent 01 skeleton."""

from datetime import datetime, timedelta, timezone
import time
import uuid

from pydantic import ValidationError
import pytest

from agents.core.base import BaseAgent
from agents.core.config import AgentFoundationConfig
from agents.core.context import AgentExecutionContext
from agents.core.contracts import (
    AgentExecuteRequest,
    AgentInput,
    AgentMetadata,
    AgentOutput,
    sanitize_payload,
    validate_payload_size,
)
from agents.core.enums import (
    AgentType,
    ExecutionStatus,
    validate_status_transition,
)
from agents.core.exceptions import (
    AgentInputValidationError,
    AgentNotFoundError,
    AgentOutputValidationError,
    AgentTimeoutError,
    DuplicateAgentRegistrationError,
    InvalidStateTransitionError,
    UnsupportedSchemaVersionError,
)
from agents.core.executor import AgentExecutor
from agents.core.registry import AgentRegistry, initialize_agent_registry
from agents.triage.agent import TriageCorrelationAgent


def _make_context(
    *,
    agent_id: str = "triage_correlation",
    incident_id: str = "INC-2041",
    timeout_seconds: float = 5.0,
) -> AgentExecutionContext:
    return AgentExecutionContext.create(
        execution_id=str(uuid.uuid4()),
        request_id=str(uuid.uuid4()),
        correlation_id=str(uuid.uuid4()),
        agent_id=agent_id,
        incident_id=incident_id,
        actor_id="user-123",
        actor_identity="admin@aegisops.test",
        actor_role="ADMIN",
        timeout_seconds=timeout_seconds,
        config_snapshot={"agents_enabled": True, "triage_agent_enabled": True},
        source="test",
    )


class _FailingAgent(BaseAgent):
    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="failing_test_agent",
            name="Failing Test Agent",
            agent_type=AgentType.CUSTOM,
            description="Always raises an internal error.",
            version="0.1.0",
            capabilities=["testing"],
        )

    def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
        raise RuntimeError("secret-internal-stack-trace-marker")


class _SlowAgent(BaseAgent):
    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="slow_test_agent",
            name="Slow Test Agent",
            agent_type=AgentType.CUSTOM,
            description="Sleeps beyond timeout.",
            version="0.1.0",
            capabilities=["testing"],
        )

    def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
        time.sleep(0.5)
        now = datetime.now(timezone.utc)
        return AgentOutput(
            execution_id=context.execution_id,
            agent_id="slow_test_agent",
            agent_version="0.1.0",
            incident_id=context.incident_id,
            status=ExecutionStatus.SUCCEEDED,
            started_at=context.started_at,
            completed_at=now,
            duration_ms=500,
        )


class _BadOutputAgent(BaseAgent):
    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="bad_output_agent",
            name="Bad Output Agent",
            agent_type=AgentType.CUSTOM,
            description="Returns mismatched execution_id.",
            version="0.1.0",
            capabilities=["testing"],
        )

    def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
        now = datetime.now(timezone.utc)
        return AgentOutput(
            execution_id=str(uuid.uuid4()),  # mismatched!
            agent_id="bad_output_agent",
            agent_version="0.1.0",
            incident_id=context.incident_id,
            status=ExecutionStatus.SUCCEEDED,
            started_at=context.started_at,
            completed_at=now,
            duration_ms=1,
        )


def test_valid_agent_input_generates_defaults():
    inp = AgentInput(
        incident_id="INC-2041",
        payload={"title": "DB timeout", "description": "Cannot connect"},
    )
    assert inp.schema_version == "1.0"
    assert uuid.UUID(inp.request_id)
    assert uuid.UUID(inp.correlation_id)
    assert inp.requested_at.tzinfo == timezone.utc
    assert inp.source == "manual"


def test_invalid_agent_input_and_spoofed_context_fields_rejected():
    with pytest.raises(ValidationError):
        AgentInput(incident_id="   ", payload={})

    with pytest.raises(ValidationError):
        AgentInput(incident_id="INC 2041", payload={})

    with pytest.raises(ValidationError):
        AgentInput(incident_id="INC-2041", source="untrusted_client")

    with pytest.raises(ValidationError):
        AgentInput(
            incident_id="INC-2041",
            requested_at=datetime(2026, 12, 26, 10, 0, 0),  # naive datetime rejected
        )

    with pytest.raises(ValidationError):
        AgentExecuteRequest(
            incident_id="INC-2041",
            payload={"title": "x", "description": "y"},
            actor_role="ADMIN",  # type: ignore[call-arg]
        )


def test_unsupported_schema_version_rejected():
    with pytest.raises(UnsupportedSchemaVersionError):
        AgentInput(schema_version="2.0", incident_id="INC-2041")

    with pytest.raises(UnsupportedSchemaVersionError):
        AgentOutput(
            schema_version="9.9",
            execution_id=str(uuid.uuid4()),
            agent_id="triage_correlation",
            agent_version="0.1.0",
            incident_id="INC-2041",
            status=ExecutionStatus.SUCCEEDED,
            started_at=datetime.now(timezone.utc),
            completed_at=datetime.now(timezone.utc),
            duration_ms=0,
        )


def test_agent_output_confidence_bounds_and_validation():
    now = datetime.now(timezone.utc)
    valid = AgentOutput(
        execution_id=str(uuid.uuid4()),
        agent_id="triage_correlation",
        agent_version="0.1.0",
        incident_id="INC-2041",
        status=ExecutionStatus.SUCCEEDED,
        confidence=None,
        started_at=now,
        completed_at=now,
        duration_ms=0,
    )
    assert valid.confidence is None

    with pytest.raises(ValidationError):
        AgentOutput(
            execution_id=str(uuid.uuid4()),
            agent_id="triage_correlation",
            agent_version="0.1.0",
            incident_id="INC-2041",
            status=ExecutionStatus.SUCCEEDED,
            confidence=1.5,
            started_at=now,
            completed_at=now,
            duration_ms=0,
        )

    with pytest.raises(ValidationError):
        AgentOutput(
            execution_id=str(uuid.uuid4()),
            agent_id="triage_correlation",
            agent_version="0.1.0",
            incident_id="INC-2041",
            status=ExecutionStatus.SUCCEEDED,
            confidence=-0.1,
            started_at=now,
            completed_at=now,
            duration_ms=0,
        )


def test_payload_size_limit_enforced():
    validate_payload_size({"title": "ok"}, {}, max_bytes=256)
    with pytest.raises(AgentInputValidationError):
        validate_payload_size({"blob": "x" * 1024}, {}, max_bytes=512)


def test_registry_register_duplicate_unknown_and_disabled():
    reg = AgentRegistry()
    initialize_agent_registry(reg)
    assert reg.contains("triage_correlation")

    meta = reg.get_metadata("triage_correlation")
    assert meta.name == "Triage & Correlation Agent"
    assert meta.version == "0.7.0"
    assert meta.capabilities == [
        "input_validation",
        "execution_tracking",
        "incident_ingestion",
        "incident_normalization",
        "incident_classification",
        "rule_based_classification",
        "explainable_classification",
        "confidence_scoring",
        "severity_assessment",
        "priority_assessment",
        "impact_assessment",
        "urgency_assessment",
        "sla_evaluation",
        "explainable_assessment",
        "incident_deduplication",
        "incident_fingerprinting",
        "exact_duplicate_detection",
        "near_duplicate_detection",
        "similarity_scoring",
        "canonical_incident_recommendation",
        "explainable_deduplication",
        "incident_correlation",
        "temporal_correlation",
        "service_dependency_analysis",
        "topology_correlation",
        "incident_relationship_scoring",
        "incident_grouping",
        "cascading_failure_detection",
        "root_cause_candidate_ranking",
        "explainable_correlation",
    ]
    assert meta.foundation_stage is True

    with pytest.raises(DuplicateAgentRegistrationError):
        reg.register(TriageCorrelationAgent())

    with pytest.raises(AgentNotFoundError):
        reg.get("does_not_exist")

    disabled_cfg = AgentFoundationConfig(agents_enabled=False, triage_agent_enabled=True)
    assert reg.is_enabled("triage_correlation", disabled_cfg) is False
    assert reg.get_metadata("triage_correlation", disabled_cfg).enabled is False

    enabled_cfg = AgentFoundationConfig(agents_enabled=True, triage_agent_enabled=True)
    assert reg.is_enabled("triage_correlation", enabled_cfg) is True
    assert reg.get_metadata("triage_correlation", enabled_cfg).enabled is True

    with pytest.raises(AgentNotFoundError):
        reg.is_enabled("unknown_agent", enabled_cfg)


def test_lifecycle_transitions_valid_and_invalid():
    assert validate_status_transition(ExecutionStatus.PENDING, ExecutionStatus.RUNNING) == ExecutionStatus.RUNNING
    assert validate_status_transition(ExecutionStatus.PENDING, ExecutionStatus.CANCELLED) == ExecutionStatus.CANCELLED
    assert validate_status_transition(ExecutionStatus.RUNNING, ExecutionStatus.SUCCEEDED) == ExecutionStatus.SUCCEEDED
    assert validate_status_transition(ExecutionStatus.RUNNING, ExecutionStatus.FAILED) == ExecutionStatus.FAILED
    assert validate_status_transition(ExecutionStatus.RUNNING, ExecutionStatus.TIMED_OUT) == ExecutionStatus.TIMED_OUT
    assert validate_status_transition(ExecutionStatus.RUNNING, ExecutionStatus.CANCELLED) == ExecutionStatus.CANCELLED

    invalid_pairs = [
        (ExecutionStatus.PENDING, ExecutionStatus.SUCCEEDED),
        (ExecutionStatus.PENDING, ExecutionStatus.FAILED),
        (ExecutionStatus.PENDING, ExecutionStatus.TIMED_OUT),
        (ExecutionStatus.SUCCEEDED, ExecutionStatus.RUNNING),
        (ExecutionStatus.FAILED, ExecutionStatus.RUNNING),
        (ExecutionStatus.TIMED_OUT, ExecutionStatus.RUNNING),
        (ExecutionStatus.CANCELLED, ExecutionStatus.RUNNING),
        (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED),
    ]
    for src, dst in invalid_pairs:
        with pytest.raises(InvalidStateTransitionError):
            validate_status_transition(src, dst)


def test_configuration_validation():
    cfg = AgentFoundationConfig()
    assert cfg.agents_enabled is True
    assert cfg.triage_agent_enabled is True
    assert cfg.execution_timeout_seconds == 30.0
    assert cfg.max_payload_bytes == 65536

    with pytest.raises(ValidationError):
        AgentFoundationConfig(execution_timeout_seconds=0)
    with pytest.raises(ValidationError):
        AgentFoundationConfig(execution_timeout_seconds=601)
    with pytest.raises(ValidationError):
        AgentFoundationConfig(max_payload_bytes=10)
    with pytest.raises(ValidationError):
        AgentFoundationConfig(max_payload_bytes=5_000_000)


def test_triage_skeleton_execution_and_validation():
    from agents.triage.ingestion import IncidentIngestionService

    class _NoDbRepo:
        def get_incident_by_id(self, incident_id: str):
            return None

    agent = TriageCorrelationAgent(
        ingestion_service=IncidentIngestionService(repository=_NoDbRepo())  # type: ignore[arg-type]
    )
    ctx = _make_context()
    inp = AgentInput(
        incident_id="INC-2041",
        payload={
            "title": "Database connection timeout",
            "description": "Application cannot connect to the database.",
        },
    )
    out = agent.execute(inp, ctx)
    validated = agent.validate_output(out, ctx)
    assert validated.status == ExecutionStatus.SUCCEEDED
    assert validated.agent_id == "triage_correlation"
    assert validated.agent_version == "0.7.0"
    assert validated.confidence is None
    assert validated.error is None
    assert validated.result["input_validated"] is True
    assert validated.result["normalization_status"] == "partial"
    assert validated.result["normalized_incident"]["incident_id"] == "INC-2041"
    assert validated.result["normalized_incident"]["source"] == "manual"
    assert validated.result["triage_status"] == "not_implemented"
    assert validated.result["classification"]["schema_version"] == "1.0"
    assert validated.result["classification"]["taxonomy_version"] == "1.0.0"
    assert validated.result["classification"]["category"] in ("UNKNOWN", "DATABASE", "NETWORK")
    assert validated.result["severity_priority_assessment"]["schema_version"] == "1.0"
    assert validated.result["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
    assert validated.result["priority"] in ("P1", "P2", "P3", "P4", "P5", "UNKNOWN")
    assert validated.result["correlated_incident_ids"] == []
    assert "Advanced triage capabilities are not implemented." in validated.warnings

    # Reject invalid triage payload (missing description / extra field)
    with pytest.raises(AgentInputValidationError):
        agent.validate_input(AgentInput(incident_id="INC-2041", payload={"title": "Only title"}))
    with pytest.raises(AgentInputValidationError):
        agent.validate_input(
            AgentInput(
                incident_id="INC-2041",
                payload={"title": "T", "description": "D", "override_severity": "Critical"},
            )
        )


def test_executor_handles_exception_bad_output_and_timeout():
    executor = AgentExecutor()
    inp = AgentInput(incident_id="INC-2041", payload={"title": "t", "description": "d"})

    # Internal exception does not leak raw message
    with pytest.raises(Exception) as exc_info:
        executor.invoke(_FailingAgent(), inp, _make_context(agent_id="failing_test_agent"))
    assert "secret-internal-stack-trace-marker" not in str(exc_info.value)

    # Mismatched output context fails validation
    with pytest.raises(AgentOutputValidationError):
        executor.invoke(_BadOutputAgent(), inp, _make_context(agent_id="bad_output_agent"))

    # Timeout reports honestly without claiming forced termination
    with pytest.raises(AgentTimeoutError) as timeout_exc:
        executor.invoke(_SlowAgent(), inp, _make_context(agent_id="slow_test_agent", timeout_seconds=0.05))
    assert "could not be forcibly terminated" in timeout_exc.value.safe_message


def test_sensitive_data_redaction():
    raw = {
        "title": "Auth failure",
        "description": "Header Bearer eyJhbGciOiJIUzI1NiJ9.abc.def and key AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz",
        "password": "super-secret-password",
        "nested": {
            "api_key": "sk-1234567890abcdefghijklmnop",
            "refresh_token": "tok-xyz",
            "safe_field": "kept",
        },
        "items": [{"client_secret": "shh"}, "token=my-inline-secret"],
    }
    cleaned = sanitize_payload(raw)
    # Original dict untouched
    assert raw["password"] == "super-secret-password"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["refresh_token"] == "[REDACTED]"
    assert cleaned["nested"]["safe_field"] == "kept"
    assert cleaned["items"][0]["client_secret"] == "[REDACTED]"
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned["description"]
    assert "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz" not in cleaned["description"]
    assert "my-inline-secret" not in cleaned["items"][1]


def test_agent_health_check_states():
    agent = TriageCorrelationAgent()
    disabled_report = agent.health_check(AgentFoundationConfig(agents_enabled=False, triage_agent_enabled=False))
    assert disabled_report.status == "disabled"
    assert disabled_report.ready is False

    enabled_report = agent.health_check(AgentFoundationConfig(agents_enabled=True, triage_agent_enabled=True))
    assert enabled_report.status == "healthy"
    assert enabled_report.ready is True
    assert enabled_report.details["foundation_stage"] is True


def test_execution_context_is_immutable():
    ctx = _make_context()
    with pytest.raises(ValidationError):
        ctx.actor_role = "VIEWER"  # type: ignore[misc]
    assert ctx.deadline_at > ctx.started_at
    assert (ctx.deadline_at - ctx.started_at) == timedelta(seconds=ctx.timeout_seconds)
