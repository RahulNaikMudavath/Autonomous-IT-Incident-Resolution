"""Low-level agent invocation runner with contract validation and timeout handling."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
from datetime import datetime, timezone
import time

from pydantic import ValidationError

from agents.core.base import BaseAgent
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentOutput
from agents.core.exceptions import (
    AgentError,
    AgentExecutionError,
    AgentOutputValidationError,
    AgentTimeoutError,
)


@dataclass(frozen=True)
class ExecutionAttemptResult:
    """Result returned by AgentExecutor before persistence."""

    output: AgentOutput
    duration_ms: int
    completed_at: datetime


class AgentExecutor:
    """Executes a single validated agent invocation with honest timeout semantics.

    Python threads cannot be forcibly terminated; on timeout this executor
    attempts cooperative cancellation and returns promptly with TIMED_OUT while
    clearly noting that the underlying worker may still be finishing.
    """

    def invoke(
        self,
        agent: BaseAgent,
        agent_input: AgentInput,
        context: AgentExecutionContext,
    ) -> ExecutionAttemptResult:
        monotonic_start = time.monotonic()
        timeout_seconds = max(0.01, float(context.timeout_seconds))

        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"agent-{context.agent_id}")
        future = pool.submit(agent.execute, agent_input, context)
        try:
            raw_output = future.result(timeout=timeout_seconds)
        except FuturesTimeoutError as exc:
            cancelled_before_start = future.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            note = (
                "Execution exceeded timeout before starting and was cancelled."
                if cancelled_before_start
                else (
                    f"Execution exceeded timeout of {timeout_seconds:.2f}s. "
                    "The underlying worker thread could not be forcibly terminated and may still be finishing."
                )
            )
            raise AgentTimeoutError(note) from exc
        except AgentError:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        except Exception as exc:
            pool.shutdown(wait=False, cancel_futures=True)
            raise AgentExecutionError(
                "Agent execution failed due to an internal error."
            ) from exc
        else:
            pool.shutdown(wait=False)

        completed_at = datetime.now(timezone.utc)
        duration_ms = max(0, int(round((time.monotonic() - monotonic_start) * 1000)))

        if not isinstance(raw_output, AgentOutput):
            raise AgentOutputValidationError(
                "Agent returned an object that is not an AgentOutput contract."
            )

        try:
            validated = agent.validate_output(raw_output, context)
        except AgentOutputValidationError:
            raise
        except ValidationError as exc:
            raise AgentOutputValidationError(
                "Agent output failed schema validation."
            ) from exc
        except Exception as exc:
            raise AgentOutputValidationError(
                "Agent output validation failed."
            ) from exc

        return ExecutionAttemptResult(
            output=validated,
            duration_ms=duration_ms,
            completed_at=completed_at,
        )
