"""Strict AI output validation and deterministic-first hybrid decision engine."""

from dataclasses import dataclass
import json
from typing import Any

from pydantic import ValidationError

from agents.triage.ai.schemas import (
    ALLOWED_RELATIONSHIP_TYPES,
    AIClassificationSuggestion,
    AICorrelationSuggestion,
    AISeveritySuggestion,
    AITriageRawResponse,
)
from agents.triage.assessment.enums import AssessmentSeverity
from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.classification.taxonomy import (
    CATEGORY_SUBCATEGORIES,
    IncidentCategory,
    IncidentSubcategory,
)
from agents.triage.correlation.schemas import CorrelationResult
from agents.triage.schemas import NormalizedIncident


_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
    "UNKNOWN": 0,
}

_CATEGORY_ALIASES: dict[str, IncidentCategory] = {
    "AUTHENTICATION": IncidentCategory.SECURITY,
    "PERFORMANCE": IncidentCategory.COMPUTE,
    "DEPENDENCY": IncidentCategory.APPLICATION,
}


@dataclass(frozen=True)
class ValidatedAIMerge:
    """Validated AI fields plus transparent hybrid merge metadata."""

    classification: AIClassificationSuggestion | None
    severity_assessment: AISeveritySuggestion | None
    summary: str | None
    correlated_incidents: tuple[AICorrelationSuggestion, ...]
    recommended_actions: tuple[str, ...]
    missing_information: tuple[str, ...]
    unverified_hypotheses: tuple[str, ...]
    requires_human_review: bool
    review_reasons: tuple[str, ...]
    rejected_suggestions: tuple[str, ...]
    has_low_confidence_only: bool
    hybrid_decision: dict[str, Any]


def _normalize_category(raw_cat: str) -> tuple[IncidentCategory | None, str | None]:
    cleaned = (raw_cat or "").strip().upper().replace(" ", "_")
    if cleaned in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[cleaned], f"mapped:{cleaned}->{_CATEGORY_ALIASES[cleaned].value}"
    try:
        return IncidentCategory(cleaned), None
    except ValueError:
        return None, None


def _normalize_subcategory(
    category: IncidentCategory,
    raw_sub: str | None,
) -> IncidentSubcategory | None:
    if not raw_sub:
        return None
    cleaned = raw_sub.strip().upper().replace(" ", "_")
    try:
        sub = IncidentSubcategory(cleaned)
    except ValueError:
        return None
    if sub in CATEGORY_SUBCATEGORIES.get(category, frozenset()):
        return sub
    return None


def _normalize_severity(raw_sev: str) -> AssessmentSeverity | None:
    cleaned = (raw_sev or "").strip().upper()
    try:
        return AssessmentSeverity(cleaned)
    except ValueError:
        return None


def _filter_evidence_refs(
    refs: list[str],
    allowed_refs: frozenset[str],
    rejected: list[str],
    context_label: str,
) -> list[str]:
    valid: list[str] = []
    seen: set[str] = set()
    for r in refs:
        clean = str(r).strip()
        if not clean or clean in seen:
            continue
        if clean not in allowed_refs:
            rejected.append(f"Rejected invalid evidence_ref '{clean}' on {context_label}.")
            continue
        seen.add(clean)
        valid.append(clean)
    return valid


def parse_and_validate_ai_output(
    *,
    raw_text: str,
    current_incident_id: str,
    allowed_candidate_ids: frozenset[str],
    allowed_evidence_refs: frozenset[str],
    min_confidence: float,
    max_candidates: int,
    normalized: NormalizedIncident,
    det_classification: ClassificationResult | None,
    det_assessment: SeverityPriorityAssessment | None,
    det_correlation: CorrelationResult | None,
) -> ValidatedAIMerge:
    """Strictly parse JSON, validate against schema & taxonomy, and merge safely."""
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError(f"Malformed JSON from AI provider: {type(exc).__name__}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("AI provider JSON root must be an object.")

    try:
        raw = AITriageRawResponse.model_validate(parsed)
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(p) for p in first.get("loc", ()))
        raise ValueError(f"AI response failed schema validation at '{loc or 'root'}'.") from exc

    rejected: list[str] = []
    review_reasons: list[str] = []
    protected_rules: list[str] = []
    requires_human_review = bool(raw.requires_human_review)
    accepted_high_conf_count = 0
    saw_low_conf = False

    # 1. Validate classification against existing taxonomy.
    validated_cls: AIClassificationSuggestion | None = None
    if raw.classification is not None:
        cat_enum, alias_note = _normalize_category(raw.classification.category)
        if cat_enum is None:
            rejected.append(
                f"Rejected unsupported classification category '{raw.classification.category}'."
            )
            review_reasons.append("INVALID_AI_CATEGORY")
            requires_human_review = True
        else:
            if alias_note:
                rejected.append(f"Normalized classification alias ({alias_note}).")
            sub_enum = _normalize_subcategory(cat_enum, raw.classification.subcategory)
            if raw.classification.subcategory and sub_enum is None:
                rejected.append(
                    f"Rejected invalid subcategory '{raw.classification.subcategory}' for category '{cat_enum.value}'."
                )
            refs = _filter_evidence_refs(
                raw.classification.evidence_refs,
                allowed_evidence_refs,
                rejected,
                "classification",
            )
            validated_cls = AIClassificationSuggestion(
                category=cat_enum.value,
                subcategory=sub_enum.value if sub_enum is not None else None,
                confidence=round(float(raw.classification.confidence), 4),
                reason=raw.classification.reason,
                evidence_refs=refs,
            )
            if validated_cls.confidence < min_confidence:
                saw_low_conf = True
                review_reasons.append("AI_CLASSIFICATION_LOW_CONFIDENCE")
                requires_human_review = True
            else:
                accepted_high_conf_count += 1

    # 2. Validate severity against existing AssessmentSeverity enumeration.
    validated_sev: AISeveritySuggestion | None = None
    if raw.severity_assessment is not None:
        sev_enum = _normalize_severity(raw.severity_assessment.suggested_severity)
        if sev_enum is None:
            rejected.append(
                f"Rejected unsupported severity '{raw.severity_assessment.suggested_severity}'."
            )
            review_reasons.append("INVALID_AI_SEVERITY")
            requires_human_review = True
        else:
            validated_sev = AISeveritySuggestion(
                suggested_severity=sev_enum.value,
                confidence=round(float(raw.severity_assessment.confidence), 4),
                reason=raw.severity_assessment.reason,
                impact_indicators=[str(i).strip()[:160] for i in raw.severity_assessment.impact_indicators if str(i).strip()][:10],
                missing_information=[str(m).strip()[:160] for m in raw.severity_assessment.missing_information if str(m).strip()][:10],
            )
            if validated_sev.confidence < min_confidence:
                saw_low_conf = True
                review_reasons.append("AI_SEVERITY_LOW_CONFIDENCE")
                requires_human_review = True
            else:
                accepted_high_conf_count += 1

    # 3. Validate correlated incidents strictly against allowed candidates (anti-hallucination).
    corr_by_id: dict[str, AICorrelationSuggestion] = {}
    for item in raw.correlated_incidents:
        cid = item.incident_id.strip()
        if cid == current_incident_id:
            rejected.append(f"Rejected self-correlation referencing '{cid}'.")
            continue
        if cid not in allowed_candidate_ids:
            rejected.append(
                f"Rejected fabricated/unauthorized correlated incident_id '{cid}'."
            )
            review_reasons.append("FABRICATED_CORRELATION_REJECTED")
            requires_human_review = True
            continue
        rel = item.relationship.strip().lower().replace(" ", "_")
        if rel not in ALLOWED_RELATIONSHIP_TYPES:
            rejected.append(
                f"Rejected unsupported relationship type '{item.relationship}' for '{cid}'."
            )
            continue
        refs = _filter_evidence_refs(
            item.evidence_refs,
            allowed_evidence_refs,
            rejected,
            f"correlation:{cid}",
        )
        candidate_obj = AICorrelationSuggestion(
            incident_id=cid,
            relationship=rel,
            confidence=round(float(item.confidence), 4),
            reason=item.reason,
            evidence_refs=refs,
        )
        if cid in corr_by_id:
            rejected.append(f"Rejected duplicate correlation entry for '{cid}'.")
            if candidate_obj.confidence > corr_by_id[cid].confidence:
                corr_by_id[cid] = candidate_obj
            continue
        if candidate_obj.confidence < min_confidence:
            saw_low_conf = True
            rejected.append(
                f"Rejected low-confidence correlation for '{cid}' ({candidate_obj.confidence:.2f} < {min_confidence:.2f})."
            )
            continue
        corr_by_id[cid] = candidate_obj
        accepted_high_conf_count += 1

    validated_corrs = list(corr_by_id.values())[: max(1, int(max_candidates))]

    # 4. Hybrid decision merge (deterministic safety rules always take precedence!).
    def _val(v: Any) -> str:
        return str(v.value if hasattr(v, "value") else v)

    det_cat = _val(det_classification.category) if det_classification else "UNKNOWN"
    det_cat_status = _val(det_classification.classification_status) if det_classification else "UNKNOWN"
    det_sev = _val(det_assessment.assessed_severity) if det_assessment else "UNKNOWN"
    reported_sev = (normalized.reported_severity or "").strip().upper() or None

    # Effective classification: deterministic wins when already confidently classified;
    # conflicts are flagged for human review and both preserved separately.
    effective_category = det_cat
    if validated_cls is not None and validated_cls.confidence >= min_confidence:
        if det_cat_status == "CLASSIFIED" and validated_cls.category != det_cat:
            review_reasons.append("CLASSIFICATION_CONFLICT")
            protected_rules.append("deterministic_classification_preserved_on_conflict")
            requires_human_review = True
        elif det_cat_status != "CLASSIFIED":
            effective_category = validated_cls.category
            review_reasons.append("AI_CLASSIFICATION_ADVISORY")
            requires_human_review = True

    # Effective severity: NEVER downgrade CRITICAL or manually reported High/Critical severity.
    effective_severity = det_sev
    protected_floor = reported_sev if reported_sev in ("CRITICAL", "HIGH") else None
    if det_sev == "CRITICAL":
        protected_floor = "CRITICAL"
    if validated_sev is not None:
        ai_sev = validated_sev.suggested_severity
        if protected_floor and _SEVERITY_RANK.get(ai_sev, 0) < _SEVERITY_RANK.get(protected_floor, 0):
            protected_rules.append(f"protected_severity_no_downgrade:{protected_floor}")
            review_reasons.append("AI_SEVERITY_CONFLICT_PROTECTED")
            requires_human_review = True
            effective_severity = protected_floor if det_sev == "UNKNOWN" else det_sev
        elif det_sev != "UNKNOWN" and ai_sev != det_sev and validated_sev.confidence >= min_confidence:
            review_reasons.append("SEVERITY_CONFLICT")
            protected_rules.append("deterministic_severity_preserved_on_conflict")
            requires_human_review = True
        elif det_sev == "UNKNOWN" and validated_sev.confidence >= min_confidence:
            # Advisory only — do NOT overwrite deterministic assessment record.
            review_reasons.append("AI_SEVERITY_ADVISORY")
            requires_human_review = True
            effective_severity = det_sev

    det_related_ids = list(det_correlation.related_incident_ids) if det_correlation else []
    ai_related_ids = [c.incident_id for c in validated_corrs]
    merged_related_ids = list(dict.fromkeys([*det_related_ids, *ai_related_ids]))

    hybrid_decision = {
        "deterministic_category": det_cat,
        "ai_suggested_category": validated_cls.category if validated_cls else None,
        "effective_category": effective_category,
        "deterministic_severity": det_sev,
        "reported_severity": reported_sev,
        "ai_suggested_severity": validated_sev.suggested_severity if validated_sev else None,
        "effective_severity": effective_severity,
        "deterministic_related_incident_ids": det_related_ids,
        "ai_related_incident_ids": ai_related_ids,
        "merged_related_incident_ids": merged_related_ids,
        "protected_rules_applied": protected_rules,
    }

    summary_clean = (raw.summary or "").strip()[:1200] or None
    actions = tuple(str(a).strip()[:240] for a in raw.recommended_actions if str(a).strip())[:10]
    missing = tuple(str(m).strip()[:200] for m in raw.missing_information if str(m).strip())[:10]
    hypotheses = tuple(str(h).strip()[:240] for h in raw.unverified_hypotheses if str(h).strip())[:6]

    has_low_conf_only = bool(saw_low_conf and accepted_high_conf_count == 0 and not summary_clean)

    return ValidatedAIMerge(
        classification=validated_cls,
        severity_assessment=validated_sev,
        summary=summary_clean,
        correlated_incidents=tuple(validated_corrs),
        recommended_actions=actions,
        missing_information=missing,
        unverified_hypotheses=hypotheses,
        requires_human_review=requires_human_review,
        review_reasons=tuple(dict.fromkeys(review_reasons)),
        rejected_suggestions=tuple(rejected),
        has_low_confidence_only=has_low_conf_only,
        hybrid_decision=hybrid_decision,
    )
