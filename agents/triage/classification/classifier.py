"""Deterministic, explainable incident classification engine (Step 1.3)."""

from datetime import datetime, timezone

from agents.triage.classification.default_rules import build_default_rule_registry
from agents.triage.classification.explanations import build_explanation
from agents.triage.classification.feature_extractor import extract_features
from agents.triage.classification.rule_registry import ClassificationRuleRegistry
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.classification.scorer import (
    ClassificationPolicy,
    confidence_level_for_score,
    score_candidates,
)
from agents.triage.classification.taxonomy import (
    TAXONOMY_VERSION,
    IncidentCategory,
    IncidentSubcategory,
    get_category_display_name,
    get_subcategory_display_name,
)
from agents.triage.schemas import NormalizedIncident


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class IncidentClassifier:
    """Rule-based, evidence-backed classifier consuming NormalizedIncident."""

    def __init__(
        self,
        *,
        registry: ClassificationRuleRegistry | None = None,
        policy: ClassificationPolicy | None = None,
    ) -> None:
        self.registry = registry if registry is not None else build_default_rule_registry()
        self.policy = policy if policy is not None else ClassificationPolicy()

    def classify(
        self,
        incident: NormalizedIncident,
        *,
        policy_override: ClassificationPolicy | None = None,
        classified_at: str | None = None,
    ) -> ClassificationResult:
        """Classify a single NormalizedIncident deterministically without mutating it."""
        policy = policy_override if policy_override is not None else self.policy
        ts = classified_at or _utc_now_iso()

        if not policy.enabled:
            category = IncidentCategory.UNKNOWN
            subcategory = IncidentSubcategory.INSUFFICIENT_EVIDENCE
            explanation = build_explanation(
                status="DISABLED",
                category=category,
                subcategory=subcategory,
                confidence=0.0,
                confidence_level="NONE",
                evidence=[],
                candidates=[],
                disabled_reason="Incident classification is disabled by configuration (TRIAGE_CLASSIFICATION_ENABLED=false).",
            )
            return ClassificationResult(
                taxonomy_version=TAXONOMY_VERSION,
                ruleset_version=self.registry.ruleset_version,
                classification_status="DISABLED",
                category=category,
                subcategory=subcategory,
                category_display_name=get_category_display_name(category),
                subcategory_display_name=get_subcategory_display_name(subcategory),
                confidence=0.0,
                confidence_level="NONE",
                candidate_classifications=[],
                matched_rules=[],
                evidence=[],
                explanation=explanation,
                requires_human_review=True,
                warnings=["Incident classification is disabled by configuration."],
                classified_at=ts,
            )

        features = extract_features(incident)
        warnings: list[str] = []
        if features.suppressed_details:
            reason_summary = ", ".join(
                sorted({d.reason for d in features.suppressed_details})
            )
            warnings.append(
                f"Excluded {len(features.suppressed_details)} clause(s) from positive classification evidence ({reason_summary})."
            )

        if not features.has_active_signal:
            category = IncidentCategory.UNKNOWN
            subcategory = IncidentSubcategory.INSUFFICIENT_EVIDENCE
            explanation = build_explanation(
                status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                confidence=0.0,
                confidence_level="NONE",
                evidence=[],
                candidates=[],
                min_confidence=policy.min_confidence,
                min_margin=policy.min_margin,
                excluded_clauses=features.suppressed_details,
            )
            return ClassificationResult(
                taxonomy_version=TAXONOMY_VERSION,
                ruleset_version=self.registry.ruleset_version,
                classification_status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                category_display_name=get_category_display_name(category),
                subcategory_display_name=get_subcategory_display_name(subcategory),
                confidence=0.0,
                confidence_level="NONE",
                candidate_classifications=[],
                matched_rules=[],
                evidence=[],
                explanation=explanation,
                requires_human_review=True,
                warnings=warnings,
                classified_at=ts,
            )

        rules = self.registry.list_rules(enabled_only=True)
        candidates, evidence_by_pair = score_candidates(rules, features, policy.weights)

        if not candidates:
            category = IncidentCategory.UNKNOWN
            subcategory = IncidentSubcategory.UNRECOGNIZED_INCIDENT
            explanation = build_explanation(
                status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                confidence=0.0,
                confidence_level="NONE",
                evidence=[],
                candidates=[],
                min_confidence=policy.min_confidence,
                min_margin=policy.min_margin,
                excluded_clauses=features.suppressed_details,
            )
            return ClassificationResult(
                taxonomy_version=TAXONOMY_VERSION,
                ruleset_version=self.registry.ruleset_version,
                classification_status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                category_display_name=get_category_display_name(category),
                subcategory_display_name=get_subcategory_display_name(subcategory),
                confidence=0.0,
                confidence_level="NONE",
                candidate_classifications=[],
                matched_rules=[],
                evidence=[],
                explanation=explanation,
                requires_human_review=True,
                warnings=warnings,
                classified_at=ts,
            )

        top = candidates[0]
        top_evidence = evidence_by_pair.get((top.category, top.subcategory), [])
        top_level = confidence_level_for_score(top.score, policy)

        # Case 1: strongest candidate below minimum confidence threshold -> UNKNOWN
        if top.score < policy.min_confidence:
            category = IncidentCategory.UNKNOWN
            subcategory = IncidentSubcategory.INSUFFICIENT_EVIDENCE
            warnings.append(
                f"Top candidate {top.category.value}/{top.subcategory.value} scored {top.score:.2f}, below minimum threshold {policy.min_confidence:.2f}."
            )
            explanation = build_explanation(
                status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                confidence=top.score,
                confidence_level=top_level,
                evidence=top_evidence,
                candidates=candidates,
                min_confidence=policy.min_confidence,
                min_margin=policy.min_margin,
                excluded_clauses=features.suppressed_details,
            )
            return ClassificationResult(
                taxonomy_version=TAXONOMY_VERSION,
                ruleset_version=self.registry.ruleset_version,
                classification_status="UNKNOWN",
                category=category,
                subcategory=subcategory,
                category_display_name=get_category_display_name(category),
                subcategory_display_name=get_subcategory_display_name(subcategory),
                confidence=top.score,
                confidence_level=top_level,
                candidate_classifications=candidates,
                matched_rules=top.supporting_rule_ids,
                evidence=top_evidence,
                explanation=explanation,
                requires_human_review=True,
                warnings=warnings,
                classified_at=ts,
            )

        # Case 2: competing candidate within minimum margin -> AMBIGUOUS
        # When both candidates independently exceed high_confidence, treat an
        # exact-boundary margin (e.g. 1.00 vs 0.90) as ambiguous as well so
        # multi-fault incidents are never forced onto a single winner.
        if len(candidates) > 1:
            runner_up = candidates[1]
            margin = round(top.score - runner_up.score, 4)
            high_conf_tie = (
                top.score >= policy.high_confidence
                and runner_up.score >= policy.high_confidence
                and margin <= policy.min_margin
            )
            if runner_up.score >= policy.min_confidence and (
                margin < policy.min_margin or high_conf_tie
            ):
                category = IncidentCategory.UNKNOWN
                subcategory = IncidentSubcategory.AMBIGUOUS_CLASSIFICATION
                margin_desc = (
                    f"is below minimum margin {policy.min_margin:.2f}"
                    if margin < policy.min_margin
                    else f"is at or below minimum margin {policy.min_margin:.2f} between high-confidence candidates"
                )
                warnings.append(
                    f"Score margin {margin:.2f} between {top.category.value}/{top.subcategory.value} ({top.score:.2f}) and {runner_up.category.value}/{runner_up.subcategory.value} ({runner_up.score:.2f}) {margin_desc}."
                )
                combined_rules = sorted(
                    set(top.supporting_rule_ids) | set(runner_up.supporting_rule_ids)
                )
                combined_evidence = [
                    *top_evidence,
                    *evidence_by_pair.get((runner_up.category, runner_up.subcategory), []),
                ]
                explanation = build_explanation(
                    status="AMBIGUOUS",
                    category=category,
                    subcategory=subcategory,
                    confidence=top.score,
                    confidence_level=top_level,
                    evidence=combined_evidence,
                    candidates=candidates,
                    min_confidence=policy.min_confidence,
                    min_margin=policy.min_margin,
                    excluded_clauses=features.suppressed_details,
                )
                return ClassificationResult(
                    taxonomy_version=TAXONOMY_VERSION,
                    ruleset_version=self.registry.ruleset_version,
                    classification_status="AMBIGUOUS",
                    category=category,
                    subcategory=subcategory,
                    category_display_name=get_category_display_name(category),
                    subcategory_display_name=get_subcategory_display_name(subcategory),
                    confidence=top.score,
                    confidence_level=top_level,
                    candidate_classifications=candidates,
                    matched_rules=combined_rules,
                    evidence=combined_evidence,
                    explanation=explanation,
                    requires_human_review=True,
                    warnings=warnings,
                    classified_at=ts,
                )

        # Case 3: clear winning candidate -> CLASSIFIED
        requires_review = top.score < policy.high_confidence
        if requires_review:
            warnings.append(
                f"Classification confidence {top.score:.2f} is below high-confidence threshold {policy.high_confidence:.2f}; human review recommended."
            )
        explanation = build_explanation(
            status="CLASSIFIED",
            category=top.category,
            subcategory=top.subcategory,
            confidence=top.score,
            confidence_level=top_level,
            evidence=top_evidence,
            candidates=candidates,
            min_confidence=policy.min_confidence,
            min_margin=policy.min_margin,
            excluded_clauses=features.suppressed_details,
        )
        return ClassificationResult(
            taxonomy_version=TAXONOMY_VERSION,
            ruleset_version=self.registry.ruleset_version,
            classification_status="CLASSIFIED",
            category=top.category,
            subcategory=top.subcategory,
            category_display_name=get_category_display_name(top.category),
            subcategory_display_name=get_subcategory_display_name(top.subcategory),
            confidence=top.score,
            confidence_level=top_level,
            candidate_classifications=candidates,
            matched_rules=top.supporting_rule_ids,
            evidence=top_evidence,
            explanation=explanation,
            requires_human_review=requires_review,
            warnings=warnings,
            classified_at=ts,
        )
