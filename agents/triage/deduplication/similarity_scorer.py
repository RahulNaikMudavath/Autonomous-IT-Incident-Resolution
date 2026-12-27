"""Weighted 7-factor similarity scorer with explicit missing-evidence bounds."""

from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.schemas import ResolvedIdentity, SimilarityFactorScores
from agents.triage.deduplication.text_similarity import combined_text_similarity


def compute_similarity_factors(
    *,
    incoming: ResolvedIdentity,
    incoming_title: str,
    incoming_description: str,
    candidate: ResolvedIdentity,
    candidate_title: str,
    candidate_description: str,
    temporal_score: float | None,
    policy: DeduplicationPolicy,
) -> tuple[SimilarityFactorScores, bool]:
    """Compute bounded weighted similarity without substituting positives for unknowns."""
    w = policy.similarity_weights

    title_sim, title_rem_only = combined_text_similarity(incoming_title, candidate_title, policy)
    desc_sim, desc_rem_only = combined_text_similarity(incoming_description, candidate_description, policy)
    only_remediation = title_rem_only or desc_rem_only

    # Service identity (missing != match!)
    svc_sim: float | None = None
    if incoming.service_identity and candidate.service_identity:
        svc_sim = 1.0 if incoming.service_identity == candidate.service_identity else 0.0

    # Host / resource identity (missing != match!)
    res_sim: float | None = None
    if incoming.resource_identity and candidate.resource_identity:
        res_sim = 1.0 if incoming.resource_identity == candidate.resource_identity else 0.0

    # Classification compatibility
    cls_sim: float | None = None
    if incoming.classification_subcategory and candidate.classification_subcategory:
        cls_sim = 1.0 if incoming.classification_subcategory == candidate.classification_subcategory else 0.0
    elif incoming.classification_category and candidate.classification_category:
        cls_sim = 0.5 if incoming.classification_category == candidate.classification_category else 0.0

    # Alert signature (exact alert_name or overlapping error/HTTP codes)
    alert_sim: float | None = None
    if incoming.alert_name and candidate.alert_name:
        alert_sim = 1.0 if incoming.alert_name.lower() == candidate.alert_name.lower() else 0.0
    elif incoming.error_codes and candidate.error_codes:
        overlap = len(set(incoming.error_codes) & set(candidate.error_codes))
        union = len(set(incoming.error_codes) | set(candidate.error_codes))
        alert_sim = round(overlap / union, 4) if union else None
    elif incoming.http_status_codes and candidate.http_status_codes:
        overlap = len(set(incoming.http_status_codes) & set(candidate.http_status_codes))
        union = len(set(incoming.http_status_codes) | set(candidate.http_status_codes))
        alert_sim = round(overlap / union, 4) if union else None

    factors: list[tuple[float, float | None]] = [
        (w.title_similarity, title_sim),
        (w.description_similarity, desc_sim),
        (w.service_identity, svc_sim),
        (w.resource_identity, res_sim),
        (w.classification_compatibility, cls_sim),
        (w.alert_signature, alert_sim),
        (w.temporal_proximity, temporal_score),
    ]
    avail_weight = sum(wt for wt, val in factors if val is not None)
    missing_weight = max(0.0, 1.0 - avail_weight)
    observed = sum(wt * val for wt, val in factors if val is not None)
    avail_sim = round(min(1.0, max(0.0, observed / avail_weight)), 4) if avail_weight > 0.0 else None

    return (
        SimilarityFactorScores(
            title_similarity=title_sim,
            description_similarity=desc_sim,
            service_identity=svc_sim,
            resource_identity=res_sim,
            classification_compatibility=cls_sim,
            alert_signature=alert_sim,
            temporal_proximity=temporal_score,
            available_weight=round(avail_weight, 4),
            missing_weight=round(missing_weight, 4),
            observed_weighted_similarity=round(observed, 4),
            available_evidence_similarity=avail_sim,
            min_possible_similarity=round(observed, 4),
            max_possible_similarity=round(min(1.0, observed + missing_weight), 4),
        ),
        only_remediation,
    )
