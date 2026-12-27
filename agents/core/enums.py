"""Enumerations and lifecycle transition rules for AegisOps agents."""

from enum import Enum


SUPPORTED_INPUT_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})
SUPPORTED_OUTPUT_SCHEMA_VERSIONS: frozenset[str] = frozenset({"1.0"})


class AgentType(str, Enum):
    """Logical agent categories in the AegisOps multi-agent architecture."""

    ORCHESTRATOR = "orchestrator"
    TRIAGE = "triage"
    RCA = "rca"
    INVESTIGATION = "investigation"
    PLANNER = "planner"
    EXECUTOR = "executor"
    VALIDATION = "validation"
    CUSTOM = "custom"


class ExecutionStatus(str, Enum):
    """Standardized execution lifecycle states."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


TERMINAL_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.SUCCEEDED,
        ExecutionStatus.FAILED,
        ExecutionStatus.TIMED_OUT,
        ExecutionStatus.CANCELLED,
    }
)


ALLOWED_TRANSITIONS: dict[ExecutionStatus, frozenset[ExecutionStatus]] = {
    ExecutionStatus.PENDING: frozenset({ExecutionStatus.RUNNING, ExecutionStatus.CANCELLED}),
    ExecutionStatus.RUNNING: frozenset(
        {
            ExecutionStatus.SUCCEEDED,
            ExecutionStatus.FAILED,
            ExecutionStatus.TIMED_OUT,
            ExecutionStatus.CANCELLED,
        }
    ),
    ExecutionStatus.SUCCEEDED: frozenset(),
    ExecutionStatus.FAILED: frozenset(),
    ExecutionStatus.TIMED_OUT: frozenset(),
    ExecutionStatus.CANCELLED: frozenset(),
}


def validate_status_transition(
    current: ExecutionStatus | str,
    target: ExecutionStatus | str,
) -> ExecutionStatus:
    """Validate an execution lifecycle transition and return the target status."""
    from agents.core.exceptions import InvalidStateTransitionError

    try:
        current_status = current if isinstance(current, ExecutionStatus) else ExecutionStatus(str(current).upper())
    except ValueError as exc:
        raise InvalidStateTransitionError(f"Unknown current execution status: {current}") from exc

    try:
        target_status = target if isinstance(target, ExecutionStatus) else ExecutionStatus(str(target).upper())
    except ValueError as exc:
        raise InvalidStateTransitionError(f"Unknown target execution status: {target}") from exc

    if target_status not in ALLOWED_TRANSITIONS[current_status]:
        raise InvalidStateTransitionError(
            f"Invalid execution status transition: {current_status.value} -> {target_status.value}"
        )
    return target_status
