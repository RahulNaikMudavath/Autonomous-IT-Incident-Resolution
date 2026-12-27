"""Human-readable, sanitized explanation builder for classification decisions (Step 1.3.2)."""

from collections import Counter

from agents.triage.classification.feature_extractor import SuppressedClause
from agents.triage.classification.schemas import (
    CandidateClassification,
    ClassificationEvidence,
    ClassificationStatus,
    ConfidenceLevel,
)
from agents.triage.classification.taxonomy import (
    IncidentCategory,
    IncidentSubcategory,
    get_category_display_name,
    get_subcategory_display_name,
)


def _format_excluded_summary(excluded: tuple[SuppressedClause, ...] | list[SuppressedClause]) -> str:
    if not excluded:
        return ""
    counts = Counter(item.reason for item in excluded)
    parts = [f"{counts[k]} {k}" for k in sorted(counts.keys())]
    return f" Excluded evidence: {', '.join(parts)}."


def build_explanation(
    *,
    status: ClassificationStatus,
    category: IncidentCategory,
    subcategory: IncidentSubcategory,
    confidence: float,
    confidence_level: ConfidenceLevel,
    evidence: list[ClassificationEvidence],
    candidates: list[CandidateClassification],
    min_confidence: float = 0.60,
    min_margin: float = 0.10,
    excluded_clauses: tuple[SuppressedClause, ...] | list[SuppressedClause] = (),
    disabled_reason: str | None = None,
) -> str:
    """Build a concise explanation grounded strictly in actual classification outcomes."""
    if status == "DISABLED":
        return disabled_reason or "Incident classification is disabled by configuration."

    cat_label = get_category_display_name(category)
    sub_label = get_subcategory_display_name(subcategory)
    excluded_note = _format_excluded_summary(excluded_clauses)

    if status == "UNKNOWN":
        # Case 1: Rules matched, but the strongest candidate fell below min_confidence.
        if candidates:
            top = candidates[0]
            return (
                f"{top.category.value} / {top.subcategory.value} was identified as the strongest "
                f"candidate with confidence {top.score:.2f}, but it did not meet the minimum "
                f"classification threshold of {min_confidence:.2f}.{excluded_note} "
                "Human review is recommended."
            )
        # Case 2: No classification rule matched at all.
        if subcategory == IncidentSubcategory.INSUFFICIENT_EVIDENCE:
            return (
                "Classified as UNKNOWN / Insufficient Evidence because the normalized "
                "incident did not contain enough active signals to match any classification rule."
                f"{excluded_note} Human review is recommended."
            )
        return (
            f"Classified as {cat_label} / {sub_label} because no classification rule matched "
            f"the available incident evidence.{excluded_note} Human review is recommended."
        )

    if status == "AMBIGUOUS":
        top_two = candidates[:2]
        if len(top_two) == 2:
            margin = round(abs(top_two[0].score - top_two[1].score), 4)
            cmp_text = (
                f"margin {margin:.2f} < minimum {min_margin:.2f}"
                if margin < min_margin
                else f"margin {margin:.2f} <= minimum {min_margin:.2f} between high-confidence candidates"
            )
            return (
                "Classification is AMBIGUOUS due to competing candidates with insufficient "
                f"score separation ({cmp_text}): "
                f"{top_two[0].category.value} / {top_two[0].subcategory.value} "
                f"({top_two[0].score:.2f}) vs {top_two[1].category.value} / "
                f"{top_two[1].subcategory.value} ({top_two[1].score:.2f})."
                f"{excluded_note} Human review is recommended."
            )
        return (
            "Classification is AMBIGUOUS because competing evidence could not be separated "
            f"clearly.{excluded_note} Human review is recommended."
        )

    # Case 4: CLASSIFIED
    if not evidence:
        return (
            f"Classified as {cat_label} / {sub_label} (score {confidence:.2f}, "
            f"{confidence_level}, threshold {min_confidence:.2f}).{excluded_note}"
        )

    top_ev = sorted(evidence, key=lambda e: (-e.contribution_score, e.source_field, e.rule_id))[:3]
    parts = [
        f"{item.source_field} matched '{item.matched_value}' [{item.specificity or 'MODERATE'}] (+{item.contribution_score:.0f})"
        for item in top_ev
    ]
    review_note = (
        " Human review is recommended." if confidence_level != "HIGH" else ""
    )
    return (
        f"Classified as {cat_label} / {sub_label} (score {confidence:.2f}, {confidence_level}, "
        f"threshold {min_confidence:.2f}) because {'; '.join(parts)}."
        f"{excluded_note}{review_note}"
    )
