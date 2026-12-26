"""Shared execution service orchestrating validation, RBAC, lifecycle, persistence, and audit."""

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import time
from typing import Any
import uuid

from pydantic import ValidationError

from agents.core.config import AgentFoundationConfig, load_agent_config
from agents.core.context import AgentExecutionContext
from agents.core.contracts import (
    AgentErrorDetail,
    AgentExecuteRequest,
    AgentInput,
    AgentOutput,
    sanitize_payload,
    validate_payload_size,
)
from agents.core.enums import ExecutionStatus
from agents.core.exceptions import (
    AgentAuthorizationError,
    AgentDisabledError,
    AgentError,
    AgentExecutionConflictError,
    AgentExecutionError,
    AgentIncidentNotFoundError,
    AgentInputValidationError,
    AgentNotFoundError,
    AgentOutputValidationError,
    AgentTimeoutError,
    UnsupportedSchemaVersionError,
)
from agents.core.executor import AgentExecutor
from agents.core.registry import AgentRegistry, agent_registry
from agents.repositories.execution_repository import (
    AgentExecutionRepository,
    DuplicateExecutionError,
    sanitize_execution_for_role,
)
from backend.app.services.audit import AuditService

logger = logging.getLogger("aegisops.agents.execution")

EXECUTE_ALLOWED_ROLES: frozenset[str] = frozenset({"ADMIN", "OPERATOR"})
VIEW_ALLOWED_ROLES: frozenset[str] = frozenset({"ADMIN", "OPERATOR", "ANALYST", "VIEWER"})


@dataclass(frozen=True)
class TrustedActor:
    """Server-verified identity derived strictly from the authentication layer."""

    user_id: str
    identity: str
    role: str


@dataclass(frozen=True)
class ExecutionResponse:
    """Standardized return object from AgentExecutionService."""

    execution: dict[str, Any]
    output: AgentOutput | None
    idempotent_replay: bool = False


class AgentExecutionService:
    """Coordinates authorized, observable, idempotent agent executions."""

    def __init__(
        self,
        *,
        registry: AgentRegistry | None = None,
        repository: AgentExecutionRepository | None = None,
        executor: AgentExecutor | None = None,
        audit_service: AuditService | None = None,
    ) -> None:
        self.registry = registry if registry is not None else agent_registry
        self.repository = repository if repository is not None else AgentExecutionRepository()
        self.executor = executor if executor is not None else AgentExecutor()
        self.audit = audit_service if audit_service is not None else AuditService()

    def _log_structured(self, event: str, **fields: Any) -> None:
        safe_fields = sanitize_payload({"event": event, **fields})
        logger.info(json.dumps(safe_fields, default=str))

    def _record_audit(
        self,
        *,
        event_code: str,
        incident_id: str,
        agent_id: str,
        actor: str,
        event_type: str,
        result: str,
        details: str,
        risk_tier: str = "Low",
        payload: dict[str, Any] | None = None,
    ) -> None:
        audit_payload = sanitize_payload(
            {
                "event_code": event_code,
                "agent_id": agent_id,
                **(payload or {}),
            }
        )
        try:
            self.audit.record_event(
                incident_id=incident_id,
                agent=agent_id,
                event_type=event_type,
                risk_tier=risk_tier,
                details=f"[{event_code}] {details}",
                actor=actor,
                result=result,
                payload=audit_payload,
            )
        except Exception as exc:
            # Never lose the primary execution error if audit persistence has a transient issue.
            logger.error("Failed to record audit event %s: %s", event_code, type(exc).__name__)

    def _resolve_config(self, config: AgentFoundationConfig | None) -> AgentFoundationConfig:
        return config if config is not None else load_agent_config()

    def _resolve_idempotency_key(self, idempotency_key: str | None) -> str | None:
        if idempotency_key is None:
            return None
        cleaned = idempotency_key.strip()
        if not cleaned:
            return None
        if len(cleaned) > 128:
            raise AgentInputValidationError("Idempotency-Key must not exceed 128 characters.")
        return cleaned

    def _handle_duplicate(
        self,
        existing: dict[str, Any],
        actor: TrustedActor,
        agent_id: str,
        incident_id: str,
    ) -> ExecutionResponse:
        # Prevent leaking another non-admin user's execution record via key probing.
        if (
            actor.role.upper() != "ADMIN"
            and existing.get("requested_by_id")
            and existing["requested_by_id"] != actor.user_id
        ):
            raise AgentExecutionConflictError(
                "Idempotency-Key conflicts with an existing execution."
            )

        self._log_structured(
            "agent_execution_replayed",
            agent_id=agent_id,
            execution_id=existing.get("id"),
            incident_id=incident_id,
            status=existing.get("status"),
            correlation_id=existing.get("correlation_id"),
        )
        parsed_output: AgentOutput | None = None
        if isinstance(existing.get("output_data"), dict):
            try:
                parsed_output = AgentOutput.model_validate(existing["output_data"])
            except ValidationError:
                parsed_output = None
        return ExecutionResponse(
            execution=sanitize_execution_for_role(existing, actor.role),
            output=parsed_output,
            idempotent_replay=True,
        )

    def execute_agent(
        self,
        *,
        agent_id: str,
        request: AgentExecuteRequest | AgentInput | dict[str, Any],
        actor: TrustedActor,
        idempotency_key: str | None = None,
        config: AgentFoundationConfig | None = None,
    ) -> ExecutionResponse:
        cfg = self._resolve_config(config)
        norm_agent_id = (agent_id or "").strip()
        role = actor.role.strip().upper()

        # 1. Defense-in-depth authorization check.
        if role not in EXECUTE_ALLOWED_ROLES:
            inc_hint = (
                request.incident_id
                if isinstance(request, (AgentExecuteRequest, AgentInput))
                else str(request.get("incident_id") or "AGENTS")
            )
            self._log_structured(
                "agent_execution_denied",
                agent_id=norm_agent_id,
                incident_id=inc_hint,
                role=role,
                error_code="AGENT_EXECUTION_DENIED",
            )
            self._record_audit(
                event_code="agent_execution_denied",
                incident_id=inc_hint[:128],
                agent_id=norm_agent_id or "unknown",
                actor=actor.identity,
                event_type="Decision",
                result="Blocked",
                risk_tier="High",
                details=f"Role '{role}' is not authorized to execute agent '{norm_agent_id}'.",
                payload={"role": role, "actor_id": actor.user_id, "error_code": "AGENT_EXECUTION_DENIED"},
            )
            raise AgentAuthorizationError(
                f"Role '{role}' is not authorized to execute agents."
            )

        # 2. Retrieve registered agent.
        agent = self.registry.get(norm_agent_id)
        meta = agent.get_metadata()

        # 3. Ensure agent is enabled via configuration.
        if not cfg.is_agent_enabled(meta.agent_id):
            inc_hint = (
                request.incident_id
                if isinstance(request, (AgentExecuteRequest, AgentInput))
                else str(request.get("incident_id") or "AGENTS")
            )
            self._log_structured(
                "agent_execution_denied",
                agent_id=meta.agent_id,
                incident_id=inc_hint,
                error_code="AGENT_DISABLED",
            )
            self._record_audit(
                event_code="agent_execution_denied",
                incident_id=inc_hint[:128],
                agent_id=meta.agent_id,
                actor=actor.identity,
                event_type="Decision",
                result="Blocked",
                risk_tier="Medium",
                details=f"Agent '{meta.agent_id}' is disabled by configuration.",
                payload={"actor_id": actor.user_id, "error_code": "AGENT_DISABLED"},
            )
            raise AgentDisabledError(
                f"Agent '{meta.agent_id}' is currently disabled."
            )

        # 4. Validate agent configuration and input contract.
        agent.validate_config(cfg)
        clean_idem_key = self._resolve_idempotency_key(idempotency_key)

        try:
            if isinstance(request, AgentInput):
                agent_input = request
            elif isinstance(request, AgentExecuteRequest):
                agent_input = AgentInput(
                    schema_version=request.schema_version,
                    request_id=str(uuid.uuid4()),
                    correlation_id=request.correlation_id or str(uuid.uuid4()),
                    incident_id=request.incident_id,
                    source=request.source,
                    requested_at=request.requested_at or datetime.now(timezone.utc),
                    payload=request.payload,
                    metadata=request.metadata,
                )
            elif isinstance(request, dict):
                agent_input = AgentInput.model_validate(request)
            else:
                raise AgentInputValidationError("Unsupported request payload type.")
        except UnsupportedSchemaVersionError:
            raise
        except AgentInputValidationError:
            raise
        except ValidationError as exc:
            first = exc.errors()[0] if exc.errors() else {}
            loc = ".".join(str(p) for p in first.get("loc", ()))
            msg = first.get("msg", "Malformed agent input.")
            if "schema_version" in loc or "Unsupported input schema version" in msg:
                raise UnsupportedSchemaVersionError(
                    f"Unsupported input schema version: {msg}"
                ) from exc
            detail = f"{loc}: {msg}" if loc else msg
            raise AgentInputValidationError(f"Invalid agent input: {detail}") from exc

        validate_payload_size(
            agent_input.payload,
            agent_input.metadata,
            max_bytes=cfg.max_payload_bytes,
        )
        validated_input = agent.validate_input(agent_input)

        # 5. Validate incident existence (read-only; never mutates existing incident).
        if not self.repository.incident_exists(validated_input.incident_id):
            raise AgentIncidentNotFoundError(
                f"Incident '{validated_input.incident_id}' not found."
            )

        # 6. Check idempotency before creating a new execution.
        if clean_idem_key is not None:
            existing = self.repository.find_by_idempotency_key(
                agent_id=meta.agent_id,
                incident_id=validated_input.incident_id,
                idempotency_key=clean_idem_key,
            )
            if existing is not None:
                return self._handle_duplicate(
                    existing, actor, meta.agent_id, validated_input.incident_id
                )

        # 7. Create PENDING execution record atomically.
        execution_id = str(uuid.uuid4())
        sanitized_input_dict = sanitize_payload(validated_input.model_dump(mode="json"))

        try:
            pending_record = self.repository.create_pending(
                execution_id=execution_id,
                agent_id=meta.agent_id,
                agent_version=meta.version,
                incident_id=validated_input.incident_id,
                request_id=validated_input.request_id,
                correlation_id=validated_input.correlation_id,
                idempotency_key=clean_idem_key,
                requested_by=actor.identity,
                requested_by_id=actor.user_id,
                requested_by_role=role,
                input_data=sanitized_input_dict,
            )
        except DuplicateExecutionError as dup:
            return self._handle_duplicate(
                dup.existing_record, actor, meta.agent_id, validated_input.incident_id
            )

        self._log_structured(
            "agent_execution_requested",
            agent_id=meta.agent_id,
            agent_version=meta.version,
            execution_id=execution_id,
            incident_id=validated_input.incident_id,
            request_id=validated_input.request_id,
            correlation_id=validated_input.correlation_id,
            status=pending_record["status"],
        )
        self._record_audit(
            event_code="agent_execution_requested",
            incident_id=validated_input.incident_id,
            agent_id=meta.agent_id,
            actor=actor.identity,
            event_type="Decision",
            result="Success",
            risk_tier="Low",
            details=f"Requested execution {execution_id} of {meta.agent_id} v{meta.version}.",
            payload={
                "execution_id": execution_id,
                "request_id": validated_input.request_id,
                "correlation_id": validated_input.correlation_id,
                "status": ExecutionStatus.PENDING.value,
                "actor_id": actor.user_id,
                "role": role,
            },
        )

        # 8. Build trusted execution context & transition PENDING -> RUNNING.
        started_at = datetime.now(timezone.utc)
        mono_start = time.monotonic()
        context = AgentExecutionContext.create(
            execution_id=execution_id,
            request_id=validated_input.request_id,
            correlation_id=validated_input.correlation_id,
            agent_id=meta.agent_id,
            incident_id=validated_input.incident_id,
            actor_id=actor.user_id,
            actor_identity=actor.identity,
            actor_role=role,
            timeout_seconds=cfg.execution_timeout_seconds,
            config_snapshot=cfg.safe_snapshot(),
            source=validated_input.source,
            started_at=started_at,
        )

        self.repository.transition_status(
            execution_id=execution_id,
            expected_status=ExecutionStatus.PENDING,
            new_status=ExecutionStatus.RUNNING,
            started_at=started_at,
        )
        self._log_structured(
            "agent_execution_started",
            agent_id=meta.agent_id,
            execution_id=execution_id,
            incident_id=validated_input.incident_id,
            request_id=validated_input.request_id,
            correlation_id=validated_input.correlation_id,
            status=ExecutionStatus.RUNNING.value,
        )

        # 9. Invoke agent & handle lifecycle transitions cleanly.
        try:
            attempt = self.executor.invoke(agent, validated_input, context)
        except AgentTimeoutError as exc:
            completed_at = datetime.now(timezone.utc)
            duration_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
            failed_output = AgentOutput(
                schema_version="1.0",
                execution_id=execution_id,
                agent_id=meta.agent_id,
                agent_version=meta.version,
                incident_id=validated_input.incident_id,
                status=ExecutionStatus.TIMED_OUT,
                result={},
                confidence=None,
                warnings=[],
                error=AgentErrorDetail(code=exc.code, message=exc.safe_message, retryable=True),
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
            self.repository.transition_status(
                execution_id=execution_id,
                expected_status=ExecutionStatus.RUNNING,
                new_status=ExecutionStatus.TIMED_OUT,
                completed_at=completed_at,
                duration_ms=duration_ms,
                output_data=failed_output.model_dump(mode="json"),
                error_code=exc.code,
                error_message=exc.safe_message,
            )
            self._log_structured(
                "agent_execution_timed_out",
                agent_id=meta.agent_id,
                execution_id=execution_id,
                incident_id=validated_input.incident_id,
                request_id=validated_input.request_id,
                correlation_id=validated_input.correlation_id,
                status=ExecutionStatus.TIMED_OUT.value,
                duration_ms=duration_ms,
                error_code=exc.code,
            )
            self._record_audit(
                event_code="agent_execution_timed_out",
                incident_id=validated_input.incident_id,
                agent_id=meta.agent_id,
                actor=actor.identity,
                event_type="Outcome",
                result="Failed",
                risk_tier="Medium",
                details=f"Execution {execution_id} timed out after {duration_ms}ms.",
                payload={
                    "execution_id": execution_id,
                    "request_id": validated_input.request_id,
                    "correlation_id": validated_input.correlation_id,
                    "status": ExecutionStatus.TIMED_OUT.value,
                    "duration_ms": duration_ms,
                    "error_code": exc.code,
                },
            )
            raise
        except (AgentOutputValidationError, AgentError, Exception) as exc:
            completed_at = datetime.now(timezone.utc)
            duration_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
            if isinstance(exc, AgentError):
                safe_code = exc.code
                safe_msg = exc.safe_message
                to_raise: AgentError = exc
            else:
                safe_code = "AGENT_EXECUTION_FAILED"
                safe_msg = "Agent execution failed due to an internal error."
                to_raise = AgentExecutionError(safe_msg, code=safe_code)

            failed_output = AgentOutput(
                schema_version="1.0",
                execution_id=execution_id,
                agent_id=meta.agent_id,
                agent_version=meta.version,
                incident_id=validated_input.incident_id,
                status=ExecutionStatus.FAILED,
                result={},
                confidence=None,
                warnings=[],
                error=AgentErrorDetail(code=safe_code, message=safe_msg, retryable=False),
                started_at=started_at,
                completed_at=completed_at,
                duration_ms=duration_ms,
            )
            self.repository.transition_status(
                execution_id=execution_id,
                expected_status=ExecutionStatus.RUNNING,
                new_status=ExecutionStatus.FAILED,
                completed_at=completed_at,
                duration_ms=duration_ms,
                output_data=failed_output.model_dump(mode="json"),
                error_code=safe_code,
                error_message=safe_msg,
            )
            self._log_structured(
                "agent_execution_failed",
                agent_id=meta.agent_id,
                execution_id=execution_id,
                incident_id=validated_input.incident_id,
                request_id=validated_input.request_id,
                correlation_id=validated_input.correlation_id,
                status=ExecutionStatus.FAILED.value,
                duration_ms=duration_ms,
                error_code=safe_code,
            )
            self._record_audit(
                event_code="agent_execution_failed",
                incident_id=validated_input.incident_id,
                agent_id=meta.agent_id,
                actor=actor.identity,
                event_type="Outcome",
                result="Failed",
                risk_tier="Medium",
                details=f"Execution {execution_id} failed ({safe_code}).",
                payload={
                    "execution_id": execution_id,
                    "request_id": validated_input.request_id,
                    "correlation_id": validated_input.correlation_id,
                    "status": ExecutionStatus.FAILED.value,
                    "duration_ms": duration_ms,
                    "error_code": safe_code,
                },
            )
            raise to_raise from exc

        # 10. Persist terminal SUCCEEDED (or agent-reported FAILED) output atomically.
        output = attempt.output
        final_status = (
            output.status
            if output.status in (ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED)
            else ExecutionStatus.FAILED
        )
        duration_ms = attempt.duration_ms
        completed_at = attempt.completed_at

        final_output = output.model_copy(
            update={
                "status": final_status,
                "started_at": started_at,
                "completed_at": completed_at,
                "duration_ms": duration_ms,
            }
        )
        sanitized_output_dict = sanitize_payload(final_output.model_dump(mode="json"))

        persisted = self.repository.transition_status(
            execution_id=execution_id,
            expected_status=ExecutionStatus.RUNNING,
            new_status=final_status,
            completed_at=completed_at,
            duration_ms=duration_ms,
            output_data=sanitized_output_dict,
            error_code=final_output.error.code if final_output.error else None,
            error_message=final_output.error.message if final_output.error else None,
        )

        event_name = (
            "agent_execution_succeeded"
            if final_status == ExecutionStatus.SUCCEEDED
            else "agent_execution_failed"
        )
        self._log_structured(
            event_name,
            agent_id=meta.agent_id,
            execution_id=execution_id,
            incident_id=validated_input.incident_id,
            request_id=validated_input.request_id,
            correlation_id=validated_input.correlation_id,
            status=final_status.value,
            duration_ms=duration_ms,
            error_code=final_output.error.code if final_output.error else None,
        )
        self._record_audit(
            event_code=event_name,
            incident_id=validated_input.incident_id,
            agent_id=meta.agent_id,
            actor=actor.identity,
            event_type="Outcome",
            result="Success" if final_status == ExecutionStatus.SUCCEEDED else "Failed",
            risk_tier="Low" if final_status == ExecutionStatus.SUCCEEDED else "Medium",
            details=f"Execution {execution_id} finished with status {final_status.value} in {duration_ms}ms.",
            payload={
                "execution_id": execution_id,
                "request_id": validated_input.request_id,
                "correlation_id": validated_input.correlation_id,
                "status": final_status.value,
                "duration_ms": duration_ms,
                "error_code": final_output.error.code if final_output.error else None,
            },
        )
        return ExecutionResponse(
            execution=sanitize_execution_for_role(persisted, role),
            output=final_output,
            idempotent_replay=False,
        )

    def get_execution(
        self,
        *,
        execution_id: str,
        actor: TrustedActor,
    ) -> dict[str, Any] | None:
        role = actor.role.strip().upper()
        if role not in VIEW_ALLOWED_ROLES:
            raise AgentAuthorizationError("Not authorized to view agent executions.")
        record = self.repository.get_by_id(execution_id)
        if record is None:
            return None
        return sanitize_execution_for_role(record, role)

    def list_executions(
        self,
        *,
        actor: TrustedActor,
        agent_id: str | None = None,
        incident_id: str | None = None,
        status: str | None = None,
        correlation_id: str | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> dict[str, Any]:
        role = actor.role.strip().upper()
        if role not in VIEW_ALLOWED_ROLES:
            raise AgentAuthorizationError("Not authorized to list agent executions.")
        page_result = self.repository.list_executions(
            agent_id=agent_id,
            incident_id=incident_id,
            status=status,
            correlation_id=correlation_id,
            page=page,
            per_page=per_page,
        )
        page_result["items"] = [
            sanitize_execution_for_role(item, role) for item in page_result["items"]
        ]
        return page_result
