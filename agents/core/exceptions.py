"""Exception hierarchy for the shared AegisOps agent foundation."""


class AgentError(Exception):
    """Base error exposing only a safe machine-readable code and client-safe message."""

    default_code: str = "AGENT_ERROR"
    default_http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        http_status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code or self.default_code
        self.safe_message = message
        self.http_status = http_status if http_status is not None else self.default_http_status


class AgentNotFoundError(AgentError):
    default_code = "AGENT_NOT_FOUND"
    default_http_status = 404


class AgentDisabledError(AgentError):
    default_code = "AGENT_DISABLED"
    default_http_status = 503


class DuplicateAgentRegistrationError(AgentError):
    default_code = "DUPLICATE_AGENT_REGISTRATION"
    default_http_status = 409


class AgentConfigurationError(AgentError):
    default_code = "AGENT_CONFIGURATION_ERROR"
    default_http_status = 500


class AgentInputValidationError(AgentError):
    default_code = "AGENT_INPUT_INVALID"
    default_http_status = 400


class UnsupportedSchemaVersionError(AgentInputValidationError):
    default_code = "UNSUPPORTED_SCHEMA_VERSION"
    default_http_status = 400


class AgentOutputValidationError(AgentError):
    default_code = "AGENT_OUTPUT_INVALID"
    default_http_status = 500


class AgentAuthorizationError(AgentError):
    default_code = "AGENT_EXECUTION_DENIED"
    default_http_status = 403


class AgentIncidentNotFoundError(AgentError):
    default_code = "INCIDENT_NOT_FOUND"
    default_http_status = 404


class InvalidStateTransitionError(AgentError):
    default_code = "INVALID_STATE_TRANSITION"
    default_http_status = 409


class AgentExecutionConflictError(AgentError):
    default_code = "AGENT_EXECUTION_CONFLICT"
    default_http_status = 409


class AgentTimeoutError(AgentError):
    default_code = "AGENT_EXECUTION_TIMED_OUT"
    default_http_status = 504


class AgentExecutionError(AgentError):
    default_code = "AGENT_EXECUTION_FAILED"
    default_http_status = 500
