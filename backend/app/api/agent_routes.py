"""REST API routes for the shared AegisOps agent foundation (Step 1.1)."""

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from agents.core.config import load_agent_config
from agents.core.contracts import AgentExecuteRequest, AgentMetadata
from agents.core.exceptions import AgentError, AgentNotFoundError
from agents.core.registry import agent_registry, initialize_agent_registry
from agents.services.execution_service import (
    AgentExecutionService,
    TrustedActor,
)
from backend.app.security.dependencies import (
    AuthenticatedUser,
    require_active_user,
    require_role,
)

router = APIRouter(prefix="/api/agents", tags=["agents"])

execution_service = AgentExecutionService(registry=agent_registry)


def _to_trusted_actor(user: AuthenticatedUser) -> TrustedActor:
    return TrustedActor(
        user_id=user.id,
        identity=user.email,
        role=user.role,
    )


def _agent_error_response(exc: AgentError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.http_status,
        content={
            "detail": exc.safe_message,
            "error": {
                "code": exc.code,
                "message": exc.safe_message,
            },
        },
    )


@router.get("/executions")
def list_agent_executions(
    agent_id: str | None = Query(default=None, max_length=64),
    incident_id: str | None = Query(default=None, max_length=128),
    status: str | None = Query(default=None, max_length=32),
    correlation_id: str | None = Query(default=None, max_length=128),
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=100)] = 20,
    user: AuthenticatedUser = Depends(require_active_user),
) -> Any:
    """List persisted agent execution records with pagination and role-based sanitization."""
    try:
        return execution_service.list_executions(
            actor=_to_trusted_actor(user),
            agent_id=agent_id,
            incident_id=incident_id,
            status=status,
            correlation_id=correlation_id,
            page=page,
            per_page=per_page,
        )
    except AgentError as exc:
        return _agent_error_response(exc)


@router.get("/executions/{execution_id}")
def get_agent_execution(
    execution_id: str,
    user: AuthenticatedUser = Depends(require_active_user),
) -> Any:
    """Retrieve a single agent execution record with role-based sanitization."""
    try:
        record = execution_service.get_execution(
            execution_id=execution_id,
            actor=_to_trusted_actor(user),
        )
    except AgentError as exc:
        return _agent_error_response(exc)
    if record is None:
        raise HTTPException(status_code=404, detail="Agent execution not found")
    return record


@router.get("/{agent_id}")
def get_registered_agent(
    agent_id: str,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> Any:
    """Retrieve safe metadata and readiness report for a registered agent."""
    initialize_agent_registry(agent_registry)
    cfg = load_agent_config()
    try:
        agent = agent_registry.get(agent_id)
        metadata: AgentMetadata = agent_registry.get_metadata(agent_id, config=cfg)
        health = agent.health_check(cfg)
    except AgentNotFoundError as exc:
        return _agent_error_response(exc)
    return {
        **metadata.model_dump(mode="json"),
        "health": health.model_dump(mode="json"),
    }


@router.post("/{agent_id}/execute")
def execute_registered_agent(
    agent_id: str,
    body: AgentExecuteRequest,
    request: Request,
    principal: AuthenticatedUser = Depends(require_role("ADMIN", "OPERATOR")),
) -> Any:
    """Execute a registered agent against an existing incident using trusted server context."""
    initialize_agent_registry(agent_registry)
    cfg = load_agent_config()
    idempotency_key = request.headers.get("idempotency-key")
    try:
        res = execution_service.execute_agent(
            agent_id=agent_id,
            request=body,
            actor=_to_trusted_actor(principal),
            idempotency_key=idempotency_key,
            config=cfg,
        )
    except AgentError as exc:
        return _agent_error_response(exc)

    payload: dict[str, Any] = {
        "execution_id": res.execution["id"],
        "status": res.execution["status"],
        "idempotent_replay": res.idempotent_replay,
        "output": res.output.model_dump(mode="json") if res.output is not None else None,
        "execution": res.execution,
    }
    return JSONResponse(status_code=200, content=payload)
