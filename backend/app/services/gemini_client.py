import json
import logging
from typing import Any

from backend.app.config import settings

logger = logging.getLogger(__name__)


class GeminiService:
    """Primary Google Gemini integration with deterministic offline fallback."""

    def __init__(self) -> None:
        self._client = None
        if settings.gemini_api_key:
            try:
                from google import genai  # type: ignore

                self._client = genai.Client(api_key=settings.gemini_api_key)
            except Exception as exc:  # pragma: no cover
                logger.warning("Failed to initialize Gemini client, using fallback: %s", exc)
                self._client = None

    @property
    def is_live(self) -> bool:
        return self._client is not None

    def generate_json(self, system_prompt: str, user_prompt: str, fallback: dict[str, Any]) -> dict[str, Any]:
        if not self._client:
            return fallback

        try:
            from google.genai import types  # type: ignore

            response = self._client.models.generate_content(
                model=settings.gemini_model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )
            text = (response.text or "").strip()
            if not text:
                return fallback
            return json.loads(text)
        except Exception as exc:
            logger.warning("Gemini call failed, falling back deterministically: %s", exc)
            return fallback

    def generate_text(self, system_prompt: str, user_prompt: str, fallback: str) -> str:
        if not self._client:
            return fallback

        try:
            from google.genai import types  # type: ignore

            response = self._client.models.generate_content(
                model=settings.gemini_model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    temperature=0.2,
                ),
            )
            text = (response.text or "").strip()
            return text or fallback
        except Exception as exc:
            logger.warning("Gemini text call failed, using fallback: %s", exc)
            return fallback

    def embed_text(self, text: str) -> list[float] | None:
        if not self._client:
            return None
        try:
            result = self._client.models.embed_content(
                model="gemini-embedding-001",
                contents=text,
            )
            if result and result.embeddings:
                return list(result.embeddings[0].values)
        except Exception as exc:
            logger.debug("Gemini embedding unavailable: %s", exc)
        return None
