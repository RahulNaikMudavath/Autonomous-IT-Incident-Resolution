"""Step 1.7 AI-assisted triage service with strict validation and automatic fallback."""

from datetime import datetime, timezone
import time
from typing import Any

from agents.triage.ai.context_builder import AIContextBuilder
from agents.triage.ai.provider import (
    AIProviderError,
    AIProviderNotConfiguredError,
    AIProviderTimeoutError,
    TriageAIProvider,
    create_default_provider,
)
from agents.triage.ai.schemas import (
    AIConfigSnapshot,
    AIExecutionStatus,
    AITriageResult,
)
from agents.triage.ai.validator import parse_and_validate_ai_output
from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.correlation.schemas import CorrelationResult
from agents.triage.schemas import NormalizedIncident


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _val(v: Any) -> str:
    return str(v.value if hasattr(v, "value") else v)


def _base_hybrid_snapshot(
    *,
    normalized: NormalizedIncident,
    classification: ClassificationResult | None,
    assessment: SeverityPriorityAssessment | None,
    correlation: CorrelationResult | None,
) -> dict[str, Any]:
    det_cat = _val(classification.category) if classification else "UNKNOWN"
    det_sev = _val(assessment.assessed_severity) if assessment else "UNKNOWN"
    det_rel = list(correlation.related_incident_ids) if correlation else []
    return {
        "deterministic_category": det_cat,
        "ai_suggested_category": None,
        "effective_category": det_cat,
        "deterministic_severity": det_sev,
        "reported_severity": (normalized.reported_severity or "").strip().upper() or None,
        "ai_suggested_severity": None,
        "effective_severity": det_sev,
        "deterministic_related_incident_ids": det_rel,
        "ai_related_incident_ids": [],
        "merged_related_incident_ids": det_rel,
        "protected_rules_applied": [],
    }


class AITriageService:
    """Runs bounded AI-assisted triage and guarantees deterministic fallback."""

    def __init__(
        self,
        *,
        provider: TriageAIProvider | None = None,
        context_builder: AIContextBuilder | None = None,
    ) -> None:
        self._injected_provider = provider
        self.context_builder = context_builder if context_builder is not None else AIContextBuilder()

    def _resolve_provider(self, config: AIConfigSnapshot) -> TriageAIProvider | None:
        if self._injected_provider is not None:
            return self._injected_provider
        return create_default_provider(
            provider_name=config.provider,
            model_override=config.model,
        )

    def _fallback_result(
        self,
        *,
        config: AIConfigSnapshot,
        status: AIExecutionStatus,
        reason: str,
        provider_name: str | None,
        model_name: str | None,
        latency_ms: int | None,
        fallback_used: bool,
        normalized: NormalizedIncident,
        classification: ClassificationResult | None,
        assessment: SeverityPriorityAssessment | None,
        correlation: CorrelationResult | None,
        context_summary: dict[str, Any] | None = None,
        injection_signals: tuple[str, ...] = (),
    ) -> AITriageResult:
        return AITriageResult(
            ai_enabled=config.enabled,
            ai_assisted=False,
            ai_status=status,
            provider=provider_name,
            model=model_name,
            latency_ms=latency_ms,
            fallback_used=fallback_used,
            fallback_reason=reason,
            requires_human_review=bool(injection_signals) or status != AIExecutionStatus.DISABLED,
            review_reasons=(
                ["PROMPT_INJECTION_DETECTED"] if injection_signals else []
            ),
            prompt_injection_signals=list(injection_signals),
            context_summary=context_summary or {},
            hybrid_decision=_base_hybrid_snapshot(
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
            ),
            executed_at=_utc_now_iso(),
        )

    def analyze(
        self,
        *,
        normalized: NormalizedIncident,
        classification: ClassificationResult | None,
        assessment: SeverityPriorityAssessment | None,
        correlation: CorrelationResult | None,
        config: AIConfigSnapshot,
    ) -> AITriageResult:
        """Execute AI-assisted analysis safely; never raise on AI failure when fallback is enabled."""
        if not config.enabled:
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.DISABLED,
                reason="AI-assisted triage is disabled by configuration.",
                provider_name=config.provider,
                model_name=config.model or None,
                latency_ms=None,
                fallback_used=False,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
            )

        provider = self._resolve_provider(config)
        if provider is None or not provider.is_available():
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.NOT_CONFIGURED,
                reason=f"AI provider '{config.provider}' is not configured or credentials are missing.",
                provider_name=provider.provider_name if provider else config.provider,
                model_name=provider.model_name if provider else (config.model or None),
                latency_ms=None,
                fallback_used=True,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
            )

        built = self.context_builder.build(
            normalized=normalized,
            classification=classification,
            assessment=assessment,
            correlation=correlation,
            max_candidates=config.max_candidates,
            max_context_chars=config.max_context_chars,
        )
        ctx_summary = {
            "candidate_count": built.candidate_count,
            "evidence_count": built.evidence_count,
            "context_chars": built.context_chars,
            "truncated": built.truncated,
        }

        mono_start = time.monotonic()
        try:
            raw_text = provider.generate_json(
                system_prompt=built.system_prompt,
                user_prompt=built.user_prompt,
                timeout_seconds=config.timeout_seconds,
                max_retries=config.max_retries,
            )
            latency_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
        except AIProviderTimeoutError as exc:
            latency_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.TIMEOUT,
                reason=exc.safe_message,
                provider_name=provider.provider_name,
                model_name=provider.model_name,
                latency_ms=latency_ms,
                fallback_used=True,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
                context_summary=ctx_summary,
                injection_signals=built.prompt_injection_signals,
            )
        except AIProviderNotConfiguredError as exc:
            latency_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.NOT_CONFIGURED,
                reason=exc.safe_message,
                provider_name=provider.provider_name,
                model_name=provider.model_name,
                latency_ms=latency_ms,
                fallback_used=True,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
                context_summary=ctx_summary,
                injection_signals=built.prompt_injection_signals,
            )
        except (AIProviderError, Exception) as exc:
            latency_ms = max(0, int(round((time.monotonic() - mono_start) * 1000)))
            safe_msg = exc.safe_message if isinstance(exc, AIProviderError) else f"AI provider error ({type(exc).__name__})."
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.PROVIDER_ERROR,
                reason=safe_msg,
                provider_name=provider.provider_name,
                model_name=provider.model_name,
                latency_ms=latency_ms,
                fallback_used=True,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
                context_summary=ctx_summary,
                injection_signals=built.prompt_injection_signals,
            )

        try:
            merged = parse_and_validate_ai_output(
                raw_text=raw_text,
                current_incident_id=normalized.incident_id,
                allowed_candidate_ids=built.allowed_candidate_ids,
                allowed_evidence_refs=built.allowed_evidence_refs,
                min_confidence=config.min_confidence,
                max_candidates=config.max_candidates,
                normalized=normalized,
                det_classification=classification,
                det_assessment=assessment,
                det_correlation=correlation,
            )
        except ValueError as exc:
            return self._fallback_result(
                config=config,
                status=AIExecutionStatus.VALIDATION_FAILED,
                reason=str(exc),
                provider_name=provider.provider_name,
                model_name=provider.model_name,
                latency_ms=latency_ms,
                fallback_used=True,
                normalized=normalized,
                classification=classification,
                assessment=assessment,
                correlation=correlation,
                context_summary=ctx_summary,
                injection_signals=built.prompt_injection_signals,
            )

        review_reasons = list(merged.review_reasons)
        requires_review = merged.requires_human_review
        if built.prompt_injection_signals:
            review_reasons.append("PROMPT_INJECTION_DETECTED")
            requires_review = True

        ai_status = (
            AIExecutionStatus.LOW_CONFIDENCE
            if merged.has_low_confidence_only
            else AIExecutionStatus.COMPLETED
        )

        return AITriageResult(
            ai_enabled=True,
            ai_assisted=(ai_status == AIExecutionStatus.COMPLETED),
            ai_status=ai_status,
            provider=provider.provider_name,
            model=provider.model_name,
            latency_ms=latency_ms,
            fallback_used=(ai_status == AIExecutionStatus.LOW_CONFIDENCE),
            fallback_reason=(
                "AI returned only low-confidence recommendations; deterministic triage preserved."
                if ai_status == AIExecutionStatus.LOW_CONFIDENCE
                else None
            ),
            classification=merged.classification,
            severity_assessment=merged.severity_assessment,
            summary=merged.summary,
            correlated_incidents=list(merged.correlated_incidents),
            recommended_actions=list(merged.recommended_actions),
            missing_information=list(merged.missing_information),
            unverified_hypotheses=list(merged.unverified_hypotheses),
            requires_human_review=requires_review,
            review_reasons=list(dict.fromkeys(review_reasons)),
            rejected_suggestions=list(merged.rejected_suggestions),
            prompt_injection_signals=list(built.prompt_injection_signals),
            context_summary=ctx_summary,
            hybrid_decision=merged.hybrid_decision,
            executed_at=_utc_now_iso(),
        )
