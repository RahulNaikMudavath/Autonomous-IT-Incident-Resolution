"""Step 1.5.1 DeduplicationEngine orchestrator (recommendation-only, never mutates incidents)."""

from datetime import datetime, timezone
import json
from typing import Any

from agents.repositories.fingerprint_repository import IncidentFingerprintRepository
from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.deduplication.canonical_selector import select_canonical_candidate
from agents.triage.deduplication.compatibility import validate_compatibility
from agents.triage.deduplication.confidence import (
    compute_match_confidence,
    compute_negative_confidence,
    confidence_level_for_score,
    detect_escalations,
    should_require_review,
)
from agents.triage.deduplication.enums import (
    DeduplicationDecision,
    DeduplicationMatchMethod,
    IdentityVerificationStatus,
    RejectionReasonCode,
    SourceEventStatus,
)
from agents.triage.deduplication.exact_matcher import detect_exact_match
from agents.triage.deduplication.explanations import build_deduplication_explanation
from agents.triage.deduplication.fingerprint import (
    fingerprint_bundle_to_rows,
    generate_fingerprints,
)
from agents.triage.deduplication.identity_resolver import resolve_identity
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.schemas import (
    CandidateMatch,
    CandidateSummary,
    CompatibilityCheck,
    DeduplicationResult,
    RejectedCandidate,
    ResolvedIdentity,
)
from agents.triage.deduplication.similarity_scorer import compute_similarity_factors
from agents.triage.deduplication.temporal import evaluate_temporal_compatibility
from agents.triage.normalizer import normalize_logs, normalize_source, normalize_timestamp_utc
from agents.triage.schemas import NormalizedIncident

_MAX_REJECTED_DIAGNOSTICS = 20

_RULE_TO_REJECTION_CODE: dict[str, RejectionReasonCode] = {
    "SAFE_NOT_SELF": RejectionReasonCode.SELF_MATCH,
    "SAFE_SCOPE_MATCH": RejectionReasonCode.SCOPE_MISMATCH,
    "SAFE_ENV_COMPATIBLE": RejectionReasonCode.ENVIRONMENT_MISMATCH,
    "SAFE_RESOURCE_COMPATIBLE": RejectionReasonCode.RESOURCE_MISMATCH,
    "SAFE_ALERT_CONDITION": RejectionReasonCode.ALERT_CONDITION_MISMATCH,
    "SAFE_OCCURRENCE_ID": RejectionReasonCode.DIFFERENT_OCCURRENCE,
    "SAFE_HTTP_SIGNATURE": RejectionReasonCode.ERROR_SIGNATURE_MISMATCH,
    "SAFE_ERROR_SIGNATURE": RejectionReasonCode.ERROR_SIGNATURE_MISMATCH,
    "SAFE_CLASSIFICATION_COMPATIBLE": RejectionReasonCode.CLASSIFICATION_INCOMPATIBLE,
    "SAFE_TEMPORAL_LIFECYCLE": RejectionReasonCode.OUTSIDE_TIME_WINDOW,
}


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _candidate_row_to_normalized(
    row: dict[str, Any],
    *,
    authorized_scope_id: str,
) -> tuple[NormalizedIncident, ResolvedIdentity]:
    """Reconstruct read-only NormalizedIncident & ResolvedIdentity from a DB incidents row."""
    evidence: dict[str, Any] = {}
    raw_ev = row.get("evidence_json")
    if isinstance(raw_ev, str) and raw_ev.strip():
        try:
            parsed = json.loads(raw_ev)
            if isinstance(parsed, dict):
                evidence = parsed
        except json.JSONDecodeError:
            pass
    elif isinstance(raw_ev, dict):
        evidence = raw_ev

    meta: dict[str, Any] = {}
    if evidence.get("source_integration_id"):
        meta["source_integration_id"] = str(evidence["source_integration_id"])
    if evidence.get("occurrence_id"):
        meta["occurrence_id"] = str(evidence["occurrence_id"])
    env_val = str(evidence["environment"]) if evidence.get("environment") else None

    raw_source = str(evidence.get("source") or "database")
    try:
        canon_source = normalize_source(raw_source)
    except Exception:
        canon_source = "database"
    raw_logs = evidence.get("logs") if isinstance(evidence.get("logs"), list) else []
    norm_logs = normalize_logs(raw_logs)

    occurred_at = normalize_timestamp_utc(row.get("opened_at"), field_name="opened_at")
    inc = NormalizedIncident(
        incident_id=str(row["id"]),
        source=canon_source,
        source_event_id=row.get("alert_fingerprint"),
        title=str(row.get("title") or row["id"]),
        description=str(row.get("summary_text") or row.get("title") or ""),
        service=row.get("service"),
        host=evidence.get("host"),
        environment=env_val,
        alert_name=evidence.get("alert_name"),
        reported_severity=row.get("severity"),
        status=row.get("status"),
        occurred_at=occurred_at,
        received_at=occurred_at or _utc_iso(datetime.now(timezone.utc)),
        labels=evidence.get("labels") if isinstance(evidence.get("labels"), dict) else {},
        logs=norm_logs,
        metadata=meta,
    )
    ident = resolve_identity(inc, authorized_scope_id=authorized_scope_id)
    return inc, ident


def _check_map(checks: list[CompatibilityCheck], rule_id: str) -> bool | None:
    for c in checks:
        if c.rule_id == rule_id:
            if not c.hard_block and c.detail.lower().startswith(("environment missing", "resource identity missing")):
                return None
            return c.passed
    return None


def _build_rejected_candidate(
    *,
    candidate_id: str,
    retrieval_method: str,
    match_method: DeduplicationMatchMethod,
    similarity_score: float | None,
    checks: list[CompatibilityCheck],
    extra_codes: list[RejectionReasonCode],
    explanation: str,
    differing_fields: list[str],
    missing_evidence: list[str],
    temporal_compatible: bool,
) -> RejectedCandidate:
    codes: list[RejectionReasonCode] = list(extra_codes)
    applied = [c.rule_id for c in checks]
    for c in checks:
        if c.hard_block and not c.passed:
            if c.rule_id == "SAFE_TEMPORAL_LIFECYCLE" and "resolved/closed" in c.detail.lower():
                codes.append(RejectionReasonCode.LIFECYCLE_INCOMPATIBLE)
            elif c.rule_id in _RULE_TO_REJECTION_CODE:
                codes.append(_RULE_TO_REJECTION_CODE[c.rule_id])
    dedup_codes = list(dict.fromkeys(codes))
    return RejectedCandidate(
        incident_id=candidate_id,
        evaluation_status="REJECTED",
        retrieval_method=retrieval_method,
        match_method=match_method,
        similarity_score=similarity_score,
        identity_compatible=all(c.passed for c in checks if c.rule_id in ("SAFE_NOT_SELF", "SAFE_SCOPE_MATCH")),
        environment_compatible=_check_map(checks, "SAFE_ENV_COMPATIBLE"),
        resource_compatible=_check_map(checks, "SAFE_RESOURCE_COMPATIBLE"),
        classification_compatible=_check_map(checks, "SAFE_CLASSIFICATION_COMPATIBLE"),
        temporal_compatible=temporal_compatible,
        lifecycle_compatible=(
            False
            if RejectionReasonCode.LIFECYCLE_INCOMPATIBLE in dedup_codes
            else temporal_compatible
        ),
        applied_rule_ids=applied,
        rejection_reason_codes=dedup_codes,
        explanation=explanation[:400],
        missing_evidence=missing_evidence,
        conflicting_evidence=differing_fields,
    )


class DeduplicationEngine:
    """Deterministic, explainable, recommendation-only incident deduplication engine."""

    def __init__(
        self,
        *,
        policy: DeduplicationPolicy | None = None,
        fingerprint_repository: IncidentFingerprintRepository | None = None,
    ) -> None:
        self.policy = policy if policy is not None else DeduplicationPolicy()
        self.fp_repo = (
            fingerprint_repository
            if fingerprint_repository is not None
            else IncidentFingerprintRepository()
        )

    def deduplicate(
        self,
        incident: NormalizedIncident,
        *,
        classification: ClassificationResult | None = None,
        assessment: SeverityPriorityAssessment | None = None,
        authorized_scope_id: str = "default",
        policy_override: DeduplicationPolicy | None = None,
        candidates_override: list[tuple[NormalizedIncident, ResolvedIdentity | None]] | None = None,
        assessed_at: datetime | None = None,
    ) -> DeduplicationResult:
        policy = policy_override if policy_override is not None else self.policy
        now = (assessed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        now_iso = _utc_iso(now)

        if not policy.enabled:
            return DeduplicationResult(
                policy_version=policy.policy_version,
                fingerprint_version=policy.fingerprint_version,
                decision=DeduplicationDecision.DISABLED,
                is_duplicate_recommended=False,
                source_event_status=SourceEventStatus.UNKNOWN,
                confidence_basis="disabled_by_configuration",
                requires_human_review=False,
                explanation=build_deduplication_explanation(
                    decision=DeduplicationDecision.DISABLED,
                    canonical_incident_id=None,
                    match_method=DeduplicationMatchMethod.NONE,
                    similarity_score=None,
                    confidence=0.0,
                    matched_fields=[],
                    differing_fields=[],
                    candidate_summary=CandidateSummary(),
                    review_reasons=[],
                ),
                warnings=["Incident deduplication is disabled by configuration."],
                assessed_at=now_iso,
            )

        # 1. Resolve typed trusted identity & generate deterministic fingerprints
        incoming_id = resolve_identity(
            incident,
            authorized_scope_id=authorized_scope_id,
            classification=classification,
            assessment=assessment,
        )
        incoming_fps = generate_fingerprints(
            incoming_id,
            title=incident.title,
            fingerprint_version=policy.fingerprint_version,
        )

        # Persist fingerprints idempotently ONLY when enabled and using real repository
        warnings: list[str] = []
        if policy.persist_fingerprints and candidates_override is None:
            try:
                rows = fingerprint_bundle_to_rows(incoming_id, incoming_fps)
                self.fp_repo.upsert_fingerprints(rows)
            except Exception as exc:
                warnings.append(f"Fingerprint persistence skipped: {type(exc).__name__}.")

        # 2. Retrieve bounded candidates
        candidate_pairs: list[tuple[NormalizedIncident, ResolvedIdentity]] = []
        truncated = False
        strategies: list[str] = []
        fp_coverage: float | None = None
        indexed_incidents: int | None = None
        total_incidents: int | None = None
        coverage_scope = f"authorized_scope:{incoming_id.authorized_scope_id}"
        coverage_status = "UNKNOWN"

        if candidates_override is not None:
            strategies = ["in_memory_override"]
            coverage_scope = "in_memory_override"
            for c_inc, c_ident in candidates_override[: policy.max_candidates]:
                if c_inc.incident_id == incident.incident_id:
                    continue
                resolved_c = (
                    c_ident
                    if c_ident is not None
                    else resolve_identity(c_inc, authorized_scope_id=authorized_scope_id)
                )
                candidate_pairs.append((c_inc, resolved_c))
            if len(candidates_override) > policy.max_candidates:
                truncated = True
        else:
            try:
                cand_ids, truncated, strategies = self.fp_repo.retrieve_candidate_ids(
                    exclude_incident_id=incident.incident_id,
                    authorized_scope_id=incoming_id.authorized_scope_id,
                    fingerprint_version=policy.fingerprint_version,
                    source_event_hash=(
                        incoming_fps.source_event.fingerprint_hash
                        if incoming_fps.source_event
                        else None
                    ),
                    occurrence_hash=(
                        incoming_fps.occurrence.fingerprint_hash
                        if incoming_fps.occurrence
                        else None
                    ),
                    alert_condition_hash=(
                        incoming_fps.alert_condition.fingerprint_hash
                        if incoming_fps.alert_condition
                        else None
                    ),
                    incident_signature_hash=(
                        incoming_fps.incident_signature.fingerprint_hash
                        if incoming_fps.incident_signature
                        else None
                    ),
                    service_identity=incoming_id.service_identity,
                    environment=incoming_id.environment if incoming_id.environment_verified else None,
                    limit=policy.max_candidates,
                )
                db_rows = self.fp_repo.load_incidents_by_ids(cand_ids)
                for row in db_rows:
                    c_inc, c_ident = _candidate_row_to_normalized(
                        row, authorized_scope_id=incoming_id.authorized_scope_id
                    )
                    candidate_pairs.append((c_inc, c_ident))
                total_inc = self.fp_repo.count_incidents()
                if total_inc > 0:
                    fp_cnt = self.fp_repo.count_fingerprints(
                        authorized_scope_id=incoming_id.authorized_scope_id
                    )
                    indexed_incidents = fp_cnt
                    total_incidents = total_inc
                    fp_coverage = round(min(1.0, fp_cnt / total_inc), 4)
                    coverage_status = "COMPLETE_INDEX" if fp_coverage >= 1.0 else "PARTIAL_INDEX"
                    if fp_coverage < 1.0:
                        warnings.append(
                            f"Historical fingerprint indexing coverage is {fp_coverage:.0%} ({fp_cnt}/{total_inc}); run backfill CLI for full hash coverage."
                        )
            except Exception as exc:
                warnings.append(f"Candidate retrieval unavailable: {type(exc).__name__}.")

        if truncated:
            warnings.append(f"Candidate retrieval truncated at limit={policy.max_candidates}.")

        # Determine source_event_status honestly from verified source event identity!
        has_reliable_event_id = bool(
            incoming_id.source_event_id
            and incoming_id.source_system in policy.immutable_event_id_sources
        )
        source_event_status = (
            SourceEventStatus.NEW_EVENT if has_reliable_event_id else SourceEventStatus.UNKNOWN
        )

        # 3. Evaluate each candidate through exact matcher, temporal, compatibility & similarity
        matches: list[CandidateMatch] = []
        rejected_records: list[RejectedCandidate] = []
        rejected = 0
        cand_id_map: dict[str, ResolvedIdentity] = {}
        retrieval_label = ",".join(strategies) if strategies else "candidate_retrieval"

        for c_inc, c_ident in candidate_pairs:
            cand_id_map[c_ident.incident_id] = c_ident
            c_fps = generate_fingerprints(
                c_ident,
                title=c_inc.title,
                fingerprint_version=policy.fingerprint_version,
            )

            exact_method, exact_fp_type, is_replay, exact_expl = detect_exact_match(
                incoming_identity=incoming_id,
                incoming_fps=incoming_fps,
                candidate_identity=c_ident,
                candidate_fps=c_fps,
                policy=policy,
            )
            if is_replay:
                source_event_status = SourceEventStatus.REPLAYED_EVENT
            elif exact_method == DeduplicationMatchMethod.OCCURRENCE_IDENTITY:
                source_event_status = SourceEventStatus.REPEATED_OCCURRENCE

            same_occ = exact_method in (
                DeduplicationMatchMethod.SOURCE_EVENT_REPLAY,
                DeduplicationMatchMethod.OCCURRENCE_IDENTITY,
            )

            temp_ok, temp_score, temp_detail = evaluate_temporal_compatibility(
                incoming_at=incoming_id.occurred_at,
                candidate_at=c_ident.occurred_at,
                candidate_lifecycle=c_ident.lifecycle_group,
                policy=policy,
                same_verified_occurrence=same_occ,
            )

            compat_ok, checks, matched_fields, differing_fields = validate_compatibility(
                incoming_id,
                c_ident,
                temporal_compatible=temp_ok,
                temporal_detail=temp_detail,
                same_verified_occurrence=same_occ,
            )

            if not compat_ok and not is_replay:
                rejected += 1
                if len(rejected_records) < _MAX_REJECTED_DIAGNOSTICS:
                    failed_details = [c.detail for c in checks if c.hard_block and not c.passed]
                    rejected_records.append(
                        _build_rejected_candidate(
                            candidate_id=c_ident.incident_id,
                            retrieval_method=retrieval_label,
                            match_method=DeduplicationMatchMethod.NONE,
                            similarity_score=None,
                            checks=checks,
                            extra_codes=[],
                            explanation="Rejected by mandatory compatibility guard: " + "; ".join(failed_details),
                            differing_fields=differing_fields,
                            missing_evidence=[
                                f for f, present in (
                                    ("resource_identity", bool(incoming_id.resource_identity and c_ident.resource_identity)),
                                    ("environment", bool(incoming_id.environment and c_ident.environment)),
                                ) if not present
                            ],
                            temporal_compatible=temp_ok,
                        )
                    )
                continue

            factors, only_rem = compute_similarity_factors(
                incoming=incoming_id,
                incoming_title=incident.title,
                incoming_description=incident.description,
                candidate=c_ident,
                candidate_title=c_inc.title,
                candidate_description=c_inc.description,
                temporal_score=temp_score,
                policy=policy,
            )
            if only_rem and exact_method is None:
                rejected += 1
                if len(rejected_records) < _MAX_REJECTED_DIAGNOSTICS:
                    rejected_records.append(
                        _build_rejected_candidate(
                            candidate_id=c_ident.incident_id,
                            retrieval_method=retrieval_label,
                            match_method=DeduplicationMatchMethod.WEIGHTED_SIMILARITY,
                            similarity_score=None,
                            checks=checks,
                            extra_codes=[RejectionReasonCode.REMEDIATION_ONLY],
                            explanation="Rejected because symptom text contained only generic remediation/recovery phrases.",
                            differing_fields=differing_fields,
                            missing_evidence=["active_symptom_text"],
                            temporal_compatible=temp_ok,
                        )
                    )
                continue

            sim_score = (
                1.0
                if same_occ
                else (factors.available_evidence_similarity or 0.0)
            )
            coverage = 1.0 if same_occ else factors.available_weight
            passed_count = sum(1 for c in checks if c.passed)
            consistency_ratio = passed_count / len(checks) if checks else 1.0
            has_shared_anchor = bool(
                incoming_id.resource_identity and c_ident.resource_identity and incoming_id.resource_identity == c_ident.resource_identity
            ) or bool(
                incoming_id.service_identity and c_ident.service_identity and incoming_id.service_identity == c_ident.service_identity
            )

            if exact_method is not None and (compat_ok or is_replay):
                decision = DeduplicationDecision.EXACT_DUPLICATE
                method = exact_method
                expl = exact_expl
            elif (
                compat_ok
                and temp_ok
                and has_shared_anchor
                and sim_score >= policy.near_threshold
                and coverage >= policy.min_evidence_coverage
            ):
                decision = DeduplicationDecision.NEAR_DUPLICATE
                method = DeduplicationMatchMethod.WEIGHTED_SIMILARITY
                expl = (
                    f"Weighted similarity {sim_score:.2f} >= {policy.near_threshold:.2f} "
                    f"with coverage {coverage:.2f} and compatible identity/window."
                )
            elif sim_score >= policy.possible_threshold and compat_ok:
                decision = DeduplicationDecision.POSSIBLE_DUPLICATE
                method = DeduplicationMatchMethod.WEIGHTED_SIMILARITY
                expl = (
                    f"Promising similarity {sim_score:.2f}, but coverage ({coverage:.2f}) or "
                    "identity anchor is insufficient for NEAR_DUPLICATE."
                )
            else:
                rejected += 1
                if len(rejected_records) < _MAX_REJECTED_DIAGNOSTICS:
                    reason_codes = [RejectionReasonCode.BELOW_SIMILARITY_THRESHOLD]
                    if not has_shared_anchor:
                        reason_codes.append(RejectionReasonCode.INSUFFICIENT_IDENTITY)
                    rejected_records.append(
                        _build_rejected_candidate(
                            candidate_id=c_ident.incident_id,
                            retrieval_method=retrieval_label,
                            match_method=DeduplicationMatchMethod.WEIGHTED_SIMILARITY,
                            similarity_score=round(sim_score, 4),
                            checks=checks,
                            extra_codes=reason_codes,
                            explanation=(
                                f"Rejected because similarity {sim_score:.2f} is below "
                                f"possible_threshold {policy.possible_threshold:.2f}."
                            ),
                            differing_fields=differing_fields,
                            missing_evidence=[],
                            temporal_compatible=temp_ok,
                        )
                    )
                continue

            uniqueness = 1.0 if len(candidate_pairs) <= 1 else max(0.5, 1.0 - 0.1 * max(0, len(matches)))
            conf = compute_match_confidence(
                incoming=incoming_id,
                candidate=c_ident,
                match_method=method,
                evidence_coverage=coverage,
                temporal_compatible=temp_ok,
                consistency_ratio=consistency_ratio,
                match_uniqueness=uniqueness,
                policy=policy,
            )

            matches.append(
                CandidateMatch(
                    incident_id=c_ident.incident_id,
                    decision=decision,
                    match_method=method,
                    similarity_score=round(sim_score, 4),
                    confidence=conf,
                    evidence_coverage=round(coverage, 4),
                    matched_fingerprint_type=exact_fp_type,
                    matched_fields=matched_fields,
                    differing_fields=differing_fields,
                    temporal_compatible=temp_ok,
                    lifecycle_compatible=temp_ok,
                    factor_scores=factors,
                    compatibility_checks=checks,
                    explanation=expl,
                )
            )

        summary = CandidateSummary(
            retrieved=len(candidate_pairs),
            evaluated=len(candidate_pairs),
            rejected=rejected,
            truncated=truncated,
            retrieval_strategies=strategies,
            fingerprint_coverage_ratio=fp_coverage,
            indexed_incidents=indexed_incidents,
            total_incidents=total_incidents,
            coverage_scope=coverage_scope,
            coverage_status=coverage_status,
        )

        # 4. Select canonical recommendation or detect ambiguity
        top, is_ambiguous, sel_detail = select_canonical_candidate(
            incoming=incoming_id,
            matches=matches,
            candidate_identities=cand_id_map,
            policy=policy,
        )

        missing_fields: list[str] = []
        if not incoming_id.service_identity:
            missing_fields.append("service_identity")
        if not incoming_id.resource_identity:
            missing_fields.append("resource_identity")
        if not incoming_id.environment:
            missing_fields.append("environment")
        if not incoming_id.occurred_at:
            missing_fields.append("occurred_at")

        has_missing_material = (not incoming_id.resource_verified) or (not incoming_id.environment_verified)
        inferred_material = (
            incoming_id.resource_verification_status == IdentityVerificationStatus.INFERRED
            or incoming_id.environment_verification_status == IdentityVerificationStatus.INFERRED
        )

        if is_ambiguous:
            final_decision = DeduplicationDecision.AMBIGUOUS
            canonical_id = None
            matched_id = None
            is_dup_rec = False
            method = DeduplicationMatchMethod.WEIGHTED_SIMILARITY
            sim_out = matches[0].similarity_score if matches else None
            conf_out = round(min(0.60, max((m.confidence for m in matches), default=0.0)), 4)
            conf_basis = "ambiguity_capped_match_confidence"
            cov_out = matches[0].evidence_coverage if matches else 0.0
            factors_out = matches[0].factor_scores if matches else None
            checks_out = []
            matched_ev: list[str] = []
            diff_ev: list[str] = []
            sev_esc = False
            pri_esc = False
        elif top is not None:
            final_decision = top.decision
            is_dup_rec = top.decision in (
                DeduplicationDecision.EXACT_DUPLICATE,
                DeduplicationDecision.NEAR_DUPLICATE,
            )
            canonical_id = top.incident_id if is_dup_rec else None
            matched_id = top.incident_id
            method = top.match_method
            sim_out = top.similarity_score
            conf_out = top.confidence
            conf_basis = f"positive_match_confidence:{method.value}"
            cov_out = top.evidence_coverage
            factors_out = top.factor_scores
            checks_out = top.compatibility_checks
            matched_ev = list(top.matched_fields)
            diff_ev = list(top.differing_fields)
            sev_esc, pri_esc, esc_reasons = detect_escalations(
                incoming_id, cand_id_map[top.incident_id]
            )
            warnings.extend(esc_reasons)
        else:
            if not incoming_id.service_identity and not incoming_id.resource_identity:
                final_decision = DeduplicationDecision.INSUFFICIENT_EVIDENCE
            else:
                final_decision = DeduplicationDecision.NOT_DUPLICATE
            canonical_id = None
            matched_id = None
            is_dup_rec = False
            method = DeduplicationMatchMethod.NONE
            sim_out = None
            conf_out, conf_basis = compute_negative_confidence(
                incoming=incoming_id,
                candidates_evaluated=len(candidate_pairs),
                rejected_candidates=rejected_records,
                truncated=truncated,
                fingerprint_coverage_ratio=fp_coverage,
                has_missing_material_identity=has_missing_material,
            )
            cov_out = round(1.0 - len(missing_fields) / 4.0, 4)
            factors_out = None
            checks_out = []
            matched_ev = []
            diff_ev = []
            sev_esc = False
            pri_esc = False

        requires_review, review_reasons = should_require_review(
            decision=final_decision,
            confidence=conf_out,
            truncated=truncated,
            incoming=incoming_id,
            severity_escalation=sev_esc,
            priority_escalation=pri_esc,
            policy=policy,
            has_missing_material_identity=has_missing_material,
            inferred_identity_material=inferred_material,
        )

        explanation = build_deduplication_explanation(
            decision=final_decision,
            canonical_incident_id=canonical_id or matched_id,
            match_method=method,
            similarity_score=sim_out,
            confidence=conf_out,
            matched_fields=matched_ev,
            differing_fields=diff_ev,
            candidate_summary=summary,
            review_reasons=review_reasons,
            ambiguity_detail=sel_detail if is_ambiguous else "",
        )

        identity_details = {
            "service": incoming_id.service_detail.model_dump(mode="json"),
            "resource": incoming_id.resource_detail.model_dump(mode="json"),
            "environment": incoming_id.environment_detail.model_dump(mode="json"),
        }

        return DeduplicationResult(
            policy_version=policy.policy_version,
            fingerprint_version=policy.fingerprint_version,
            decision=final_decision,
            is_duplicate_recommended=is_dup_rec,
            source_event_status=source_event_status,
            canonical_incident_id=canonical_id,
            matched_incident_id=matched_id,
            match_method=method,
            similarity_score=sim_out,
            confidence=conf_out,
            confidence_level=confidence_level_for_score(conf_out, policy),
            confidence_basis=conf_basis,
            evidence_coverage=cov_out,
            fingerprints=incoming_fps,
            identity_details=identity_details,
            factor_scores=factors_out,
            candidate_summary=summary,
            candidate_matches=matches[:10],
            rejected_candidates=rejected_records,
            compatibility_checks=checks_out,
            applied_rules=[
                r
                for r in (
                    "EXACT_MATCH_PATH"
                    if method not in (DeduplicationMatchMethod.WEIGHTED_SIMILARITY, DeduplicationMatchMethod.NONE)
                    else "WEIGHTED_SIMILARITY_PATH",
                )
                if method != DeduplicationMatchMethod.NONE
            ],
            matched_evidence=matched_ev,
            conflicting_evidence=diff_ev,
            missing_fields=missing_fields,
            severity_escalation_detected=sev_esc,
            priority_escalation_detected=pri_esc,
            requires_human_review=requires_review,
            review_reasons=review_reasons,
            explanation=explanation,
            warnings=list(dict.fromkeys(warnings)),
            assessed_at=now_iso,
        )
