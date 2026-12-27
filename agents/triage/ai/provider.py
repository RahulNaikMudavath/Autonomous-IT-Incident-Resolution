"""Extensible AI provider abstraction reusing existing Gemini integration."""

from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import time


class AIProviderError(Exception):
    """Base secret-free error raised by AI providers."""

    def __init__(self, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.safe_message = message
        self.retryable = retryable


class AIProviderNotConfiguredError(AIProviderError):
    """Raised when provider credentials or SDK are missing."""


class AIProviderTimeoutError(AIProviderError):
    """Raised when an AI provider request exceeds its timeout."""


_TRANSIENT_HINTS: tuple[str, ...] = (
    "timeout",
    "timed out",
    "temporarily unavailable",
    "rate limit",
    "429",
    "503",
    "504",
    "connection reset",
    "connection aborted",
)


def _is_transient_exception(exc: Exception) -> bool:
    if isinstance(exc, (TimeoutError, ConnectionError, FuturesTimeoutError)):
        return True
    msg = str(exc).lower()
    return any(hint in msg for hint in _TRANSIENT_HINTS)


class TriageAIProvider(ABC):
    """Minimal contract for AI-assisted triage providers."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Stable lowercase provider identifier."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Model identifier used for calls (never includes credentials)."""

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if the provider is configured and ready to accept calls."""

    @abstractmethod
    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float,
        max_retries: int,
    ) -> str:
        """Return raw JSON text response from the model."""


class GeminiTriageAIProvider(TriageAIProvider):
    """Reuses the existing google-genai SDK & GEMINI_API_KEY configuration."""

    def __init__(self, *, api_key: str, model: str) -> None:
        self._api_key = (api_key or "").strip()
        self._model = (model or "gemini-3.5-flash-lite").strip()
        self._client = None
        if self._api_key:
            try:
                from google import genai  # type: ignore

                self._client = genai.Client(api_key=self._api_key)
            except Exception:
                self._client = None

    @property
    def provider_name(self) -> str:
        return "gemini"

    @property
    def model_name(self) -> str:
        return self._model

    def is_available(self) -> bool:
        return bool(self._api_key) and self._client is not None

    def _call_once(self, system_prompt: str, user_prompt: str) -> str:
        from google.genai import types  # type: ignore

        response = self._client.models.generate_content(  # type: ignore[union-attr]
            model=self._model,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                response_mime_type="application/json",
                temperature=0.1,
            ),
        )
        return (getattr(response, "text", None) or "").strip()

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float,
        max_retries: int,
    ) -> str:
        if not self.is_available():
            raise AIProviderNotConfiguredError(
                "Gemini provider is not configured (missing GEMINI_API_KEY or SDK)."
            )

        bounded_timeout = max(0.05, float(timeout_seconds))
        attempts = 1 + max(0, min(3, int(max_retries)))
        last_err: AIProviderError | None = None

        for attempt in range(attempts):
            pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="triage-ai")
            future = pool.submit(self._call_once, system_prompt, user_prompt)
            try:
                raw = future.result(timeout=bounded_timeout)
                pool.shutdown(wait=False)
                if not raw:
                    raise AIProviderError("AI provider returned an empty response.", retryable=False)
                return raw
            except FuturesTimeoutError:
                future.cancel()
                pool.shutdown(wait=False, cancel_futures=True)
                last_err = AIProviderTimeoutError(
                    f"AI provider request timed out after {bounded_timeout:.1f}s.",
                    retryable=True,
                )
            except AIProviderError as exc:
                pool.shutdown(wait=False, cancel_futures=True)
                last_err = exc
                if not exc.retryable:
                    raise
            except Exception as exc:
                pool.shutdown(wait=False, cancel_futures=True)
                retryable = _is_transient_exception(exc)
                last_err = AIProviderError(
                    f"AI provider call failed ({type(exc).__name__}).",
                    retryable=retryable,
                )
                if not retryable:
                    raise last_err from None

            if attempt + 1 < attempts:
                time.sleep(0.15 * (attempt + 1))

        assert last_err is not None
        raise last_err


class MockTriageAIProvider(TriageAIProvider):
    """Deterministic in-memory provider intended strictly for automated tests."""

    def __init__(
        self,
        *,
        response_text: str = "{}",
        available: bool = True,
        exc: Exception | None = None,
        delay_seconds: float = 0.0,
        provider_name: str = "mock",
        model_name: str = "mock-triage-v1",
    ) -> None:
        self._response_text = response_text
        self._available = available
        self._exc = exc
        self._delay_seconds = max(0.0, float(delay_seconds))
        self._provider_name = provider_name
        self._model_name = model_name
        self.call_count = 0
        self.last_system_prompt: str | None = None
        self.last_user_prompt: str | None = None

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def model_name(self) -> str:
        return self._model_name

    def is_available(self) -> bool:
        return self._available

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        timeout_seconds: float,
        max_retries: int,
    ) -> str:
        if not self._available:
            raise AIProviderNotConfiguredError("Mock provider is not configured.")
        self.call_count += 1
        self.last_system_prompt = system_prompt
        self.last_user_prompt = user_prompt
        if self._delay_seconds > timeout_seconds:
            raise AIProviderTimeoutError(
                f"AI provider request timed out after {timeout_seconds:.1f}s.",
                retryable=True,
            )
        if self._delay_seconds > 0:
            time.sleep(self._delay_seconds)
        if self._exc is not None:
            raise self._exc
        return self._response_text


def create_default_provider(*, provider_name: str, model_override: str = "") -> TriageAIProvider | None:
    """Resolve the configured AI provider without exposing credentials."""
    from backend.app.config import settings

    norm = (provider_name or "gemini").strip().lower()
    if norm == "gemini":
        effective_model = (model_override or "").strip() or (settings.gemini_model or "gemini-3.5-flash-lite").strip()
        return GeminiTriageAIProvider(
            api_key=settings.gemini_api_key,
            model=effective_model,
        )
    return None
