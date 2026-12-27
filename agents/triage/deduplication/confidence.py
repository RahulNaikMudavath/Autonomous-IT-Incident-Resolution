"""Decision-aware deduplication confidence calculation and review policy (Step 1.5.1)."""

from agents.triage.assessment.enums import PRIORITY_RANK, PriorityLevel, SEVERITY_RANK, map_reported_severity
from agents.triage.deduplication.enums import (
    DeduplicationConfidenceLevel,
    DeduplicationDecision,
    DeduplicationMatchMethod,
    IdentityVerificationStatus,
    LifecycleGroup,
    RejectionReasonCode,
)
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.schemas import RejectedCandidate, ResolvedIdentity


def confidence_level_for_score(
    score: float,
    policy: DeduplicationPolicy,
) -> DeduplicationConfidenceLevel:
    if score <= 0.0:
        return DeduplicationConfidenceLevel.NONE
    if score >= policy.high_confidence:
        return DeduplicationConfidenceLevel.HIGH
    if score >= policy.medium_confidence:
        return DeduplicationConfidenceLevel.MEDIUM
    return DeduplicationConfidenceLevel.LOW


def _identity_reliability(
    identity: ResolvedIdentity,
    *,
    match_method: DeduplicationMatchMethod = DeduplicationMatchMethod.NONE,
    candidate: ResolvedIdentity | None = None,
) -> float:
    if match_method == DeduplicationMatchMethod.SOURCE_EVENT_REPLAY:
        return 0.95
    if match_method == DeduplicationMatchMethod.OCCURRENCE_IDENTITY:
        return 0.92
    if (
        candidate is not None
        and identity.resource_identity
        and candidate.resource_identity
        and identity.resource_identity == candidate.resource_identity
    ):
        if identity.resource_verified and candidate.resource_verified:
            return 0.88 if identity.environment_verified else 0.76
        return 0.58

    score = 0.0
    if identity.service_identity:
        score += 0.30 if identity.service_detail.verification_status == IdentityVerificationStatus.VERIFIED else 0.22
    if identity.resource_identity:
        score += 0.40 if identity.resource_verified else 0.20
    if identity.environment:
        score += 0.25 if identity.environment_verified else 0.10
    if identity.source_event_id:
        score += 0.05
    return round(min(1.0, score), 4)


def compute_match_confidence(
    *,
    incoming: ResolvedIdentity,
    candidate: ResolvedIdentity,
    match_method: DeduplicationMatchMethod,
    evidence_coverage: float,
    temporal_compatible: bool,
    consistency_ratio: float,
    match_uniqueness: float,
    policy: DeduplicationPolicy,
) -> float:
    """Compute bounded evidence-quality confidence for positive matches (never 1.0 from hashes alone)."""
    cw = policy.confidence_weights
    id_reliability = _identity_reliability(
        incoming, match_method=match_method, candidate=candidate
    )

    temporal_rel = (
        0.95
        if (temporal_compatible and incoming.occurred_at and candidate.occurred_at)
        else (0.45 if temporal_compatible else 0.15)
    )
    if candidate.lifecycle_group == LifecycleGroup.UNKNOWN:
        temporal_rel = min(temporal_rel, 0.55)

    raw = (
        cw.identity_reliability * id_reliability
        + cw.evidence_coverage * max(0.0, min(1.0, evidence_coverage))
        + cw.evidence_consistency * max(0.0, min(1.0, consistency_ratio))
        + cw.match_uniqueness * max(0.0, min(1.0, match_uniqueness))
        + cw.temporal_reliability * temporal_rel
    )
    return round(min(0.99, max(0.0, raw)), 4)


def compute_negative_confidence(
    *,
    incoming: ResolvedIdentity,
    candidates_evaluated: int,
    rejected_candidates: list[RejectedCandidate],
    truncated: bool,
    fingerprint_coverage_ratio: float | None,
    has_missing_material_identity: bool,
) -> tuple[float, str]:
    """Compute evidence-based confidence for NOT_DUPLICATE / INSUFFICIENT_EVIDENCE decisions.

    Weights (sum = 1.00):
    - identity_reliability: 0.30
    - search_scope_completeness: 0.20
    - retrieval_coverage: 0.15
    - rejection_evidence_reliability: 0.15
    - evidence_consistency: 0.10
    - temporal_reliability: 0.10
    """
    id_rel = _identity_reliability(incoming)
    if id_rel <= 0.0 and candidates_evaluated == 0:
        return 0.0, "No reliable identity anchor or evaluated candidates."

    if truncated:
        scope_comp = 0.30
    elif fingerprint_coverage_ratio is None:
        scope_comp = 0.45
    else:
        scope_comp = max(0.25, min(0.95, 0.25 + 0.70 * fingerprint_coverage_ratio))

    if candidates_evaluated > 0:
        retrieval_cov = 0.90
    elif incoming.resource_verified and incoming.environment_verified:
        retrieval_cov = 0.80
    elif incoming.service_identity and incoming.resource_identity:
        retrieval_cov = 0.55
    else:
        retrieval_cov = 0.40

    if rejected_candidates:
        strong_codes = {
            RejectionReasonCode.RESOURCE_MISMATCH,
            RejectionReasonCode.ENVIRONMENT_MISMATCH,
            RejectionReasonCode.SCOPE_MISMATCH,
            RejectionReasonCode.ALERT_CONDITION_MISMATCH,
            RejectionReasonCode.ERROR_SIGNATURE_MISMATCH,
            RejectionReasonCode.CLASSIFICATION_INCOMPATIBLE,
        }
        medium_codes = {
            RejectionReasonCode.OUTSIDE_TIME_WINDOW,
            RejectionReasonCode.LIFECYCLE_INCOMPATIBLE,
            RejectionReasonCode.DIFFERENT_OCCURRENCE,
        }
        rel_vals: list[float] = []
        for rc in rejected_candidates:
            codes = set(rc.rejection_reason_codes)
            if codes & strong_codes:
                rel_vals.append(0.92)
            elif codes & medium_codes:
                rel_vals.append(0.78)
            else:
                rel_vals.append(0.55)
        rejection_rel = sum(rel_vals) / len(rel_vals)
    else:
        rejection_rel = 0.50 if not has_missing_material_identity else 0.30

    consistency = 0.95 if not has_missing_material_identity else 0.65
    temporal_rel = 0.90 if incoming.occurred_at else 0.30
    if incoming.lifecycle_group == LifecycleGroup.UNKNOWN:
        temporal_rel = min(temporal_rel, 0.55)

    score = (
        0.30 * id_rel
        + 0.20 * scope_comp
        + 0.15 * retrieval_cov
        + 0.15 * rejection_rel
        + 0.10 * consistency
        + 0.10 * temporal_rel
    )
    bounded = round(min(0.99, max(0.0, score)), 4)
    basis = (
        f"negative_evidence_score(id={id_rel:.2f}, scope={scope_comp:.2f}, "
        f"retrieval={retrieval_cov:.2f}, rejection={rejection_rel:.2f}, "
        f"consistency={consistency:.2f}, temporal={temporal_rel:.2f})"
    )
    return bounded, basis


def detect_escalations(
    incoming: ResolvedIdentity,
    candidate: ResolvedIdentity,
) -> tuple[bool, bool, list[str]]:
    """Detect if incoming report represents a severity or priority escalation over candidate."""
    sev_esc = False
    pri_esc = False
    reasons: list[str] = []

    inc_sev = map_reported_severity(incoming.assessed_severity or incoming.reported_severity)
    cand_sev = map_reported_severity(candidate.assessed_severity or candidate.reported_severity)
    if inc_sev is not None and cand_sev is not None and SEVERITY_RANK[inc_sev] > SEVERITY_RANK[cand_sev]:
        sev_esc = True
        reasons.append(
            f"Incoming severity ({inc_sev.value}) is higher than candidate '{candidate.incident_id}' ({cand_sev.value}); escalation preserved."
        )

    if incoming.priority and candidate.priority:
        try:
            inc_p = PriorityLevel(incoming.priority)
            cand_p = PriorityLevel(candidate.priority)
            if inc_p != PriorityLevel.UNKNOWN and cand_p != PriorityLevel.UNKNOWN and PRIORITY_RANK[inc_p] > PRIORITY_RANK[cand_p]:
                pri_esc = True
                reasons.append(
                    f"Incoming priority ({inc_p.value}) is higher than candidate '{candidate.incident_id}' ({cand_p.value}); escalation preserved."
                )
        except ValueError:
            pass

    return sev_esc, pri_esc, reasons


def should_require_review(
    *,
    decision: DeduplicationDecision,
    confidence: float,
    truncated: bool,
    incoming: ResolvedIdentity,
    severity_escalation: bool,
    priority_escalation: bool,
    policy: DeduplicationPolicy,
    has_missing_material_identity: bool = False,
    inferred_identity_material: bool = False,
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if decision in (
        DeduplicationDecision.POSSIBLE_DUPLICATE,
        DeduplicationDecision.AMBIGUOUS,
        DeduplicationDecision.INSUFFICIENT_EVIDENCE,
    ):
        reasons.append(f"Deduplication decision '{decision.value}' requires operator review.")
    if decision != DeduplicationDecision.DISABLED and confidence < policy.high_confidence:
        reasons.append(
            f"Deduplication confidence ({confidence:.2f}) is below high-confidence threshold ({policy.high_confidence:.2f})."
        )
    if has_missing_material_identity and decision in (
        DeduplicationDecision.NOT_DUPLICATE,
        DeduplicationDecision.INSUFFICIENT_EVIDENCE,
        DeduplicationDecision.POSSIBLE_DUPLICATE,
    ):
        reasons.append("Material identity field (structured resource or environment) is unavailable.")
    if inferred_identity_material:
        reasons.append("Inferred identity attribute (resource or environment) materially affects assessment.")
    if truncated:
        reasons.append("Candidate retrieval was truncated at configured limit; search may be incomplete.")
    if incoming.lifecycle_group == LifecycleGroup.UNKNOWN:
        reasons.append("Incident lifecycle state is unknown; continuity cannot be verified.")
    if severity_escalation or priority_escalation:
        reasons.append("Material severity or priority escalation detected relative to matched candidate.")
    return bool(reasons), list(dict.fromkeys(reasons))
