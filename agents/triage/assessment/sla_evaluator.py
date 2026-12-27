"""Independent response and resolution SLA evaluator with injected UTC clock."""

from datetime import datetime, timedelta, timezone

from agents.triage.assessment.enums import PriorityLevel, SLAStatus
from agents.triage.assessment.evidence_extractor import ExtractedAssessmentEvidence
from agents.triage.assessment.policy import SLAPolicy
from agents.triage.assessment.schemas import SLATargetEvaluation


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def evaluate_sla(
    *,
    priority: PriorityLevel,
    bundle: ExtractedAssessmentEvidence,
    sla_policy: SLAPolicy,
    assessed_at: datetime,
) -> SLATargetEvaluation:
    """Evaluate response and resolution SLA targets independently.

    Distinguishes contractual SLA targets from internal projected targets, and
    never declares a response SLA breach when acknowledgement timestamps are
    missing or a contractual breach from a newly proposed priority target.
    """
    now = assessed_at.astimezone(timezone.utc)
    opened = bundle.incident_opened_at
    ack = bundle.acknowledged_at
    resolved = bundle.resolved_at
    warnings: list[str] = []

    is_contractual = (
        bundle.contractual_response_sla_minutes is not None
        or bundle.contractual_resolution_sla_minutes is not None
    )
    if is_contractual:
        policy_source = "contractual"
        resp_target = bundle.contractual_response_sla_minutes
        res_target = bundle.contractual_resolution_sla_minutes
        pol_id = "contractual_service_sla"
    else:
        policy_source = sla_policy.policy_source
        spec = sla_policy.targets.get(priority)
        resp_target = spec.response_target_minutes if spec else None
        res_target = spec.resolution_target_minutes if spec else None
        pol_id = sla_policy.policy_id

    if priority == PriorityLevel.UNKNOWN and not is_contractual:
        return SLATargetEvaluation(
            policy_id=pol_id,
            policy_version=sla_policy.policy_version,
            policy_source=policy_source,
            is_contractual=False,
            applicable_priority=priority,
            response_target_minutes=None,
            resolution_target_minutes=None,
            incident_opened_at=_iso_utc(opened),
            assessed_at=_iso_utc(now) or "",
            acknowledged_at=_iso_utc(ack),
            resolved_at=_iso_utc(resolved),
            response_status=SLAStatus.UNKNOWN,
            resolution_status=SLAStatus.UNKNOWN,
            warnings=["No SLA target selected because assessed priority is UNKNOWN."],
        )

    if bundle.is_resolved and resolved is None and ack is None:
        return SLATargetEvaluation(
            policy_id=pol_id,
            policy_version=sla_policy.policy_version,
            policy_source=policy_source,
            is_contractual=is_contractual,
            applicable_priority=priority,
            response_target_minutes=resp_target,
            resolution_target_minutes=res_target,
            incident_opened_at=_iso_utc(opened),
            assessed_at=_iso_utc(now) or "",
            acknowledged_at=None,
            resolved_at=None,
            response_status=SLAStatus.NOT_APPLICABLE,
            resolution_status=SLAStatus.NOT_APPLICABLE,
            warnings=["Incident is resolved; no new active SLA obligation assigned."],
        )

    resp_deadline = (
        opened + timedelta(minutes=resp_target) if (opened and resp_target) else None
    )
    res_deadline = (
        opened + timedelta(minutes=res_target) if (opened and res_target) else None
    )

    # Response SLA evaluation (strictly independent of assessment time!)
    resp_remaining: float | None = None
    if resp_deadline is None:
        resp_status = SLAStatus.UNKNOWN
    elif ack is not None:
        resp_remaining = round((resp_deadline - ack).total_seconds() / 60.0, 2)
        resp_status = SLAStatus.MET if ack <= resp_deadline else SLAStatus.BREACHED
    elif bundle.is_resolved or bundle.is_recovered:
        resp_status = SLAStatus.NOT_APPLICABLE
    else:
        resp_remaining = round((resp_deadline - now).total_seconds() / 60.0, 2)
        if resp_remaining < 0:
            # Never declare breach without acknowledgement info on non-contractual projections.
            resp_status = SLAStatus.UNKNOWN
            warnings.append(
                "Response deadline has elapsed without an acknowledgement timestamp; "
                "cannot confirm whether response SLA was breached."
            )
        elif resp_remaining <= resp_target * sla_policy.at_risk_fraction:  # type: ignore[operator]
            resp_status = SLAStatus.AT_RISK
        else:
            resp_status = SLAStatus.WITHIN_TARGET

    # Resolution SLA evaluation
    res_remaining: float | None = None
    if res_deadline is None:
        res_status = SLAStatus.UNKNOWN
    elif resolved is not None:
        res_remaining = round((res_deadline - resolved).total_seconds() / 60.0, 2)
        res_status = SLAStatus.MET if resolved <= res_deadline else SLAStatus.BREACHED
    elif bundle.is_resolved or bundle.is_recovered:
        res_status = SLAStatus.NOT_APPLICABLE
    else:
        res_remaining = round((res_deadline - now).total_seconds() / 60.0, 2)
        if res_remaining < 0:
            res_status = SLAStatus.BREACHED if is_contractual else SLAStatus.AT_RISK
            if not is_contractual:
                warnings.append(
                    "Elapsed time exceeds projected internal resolution target (not a contractual breach)."
                )
        elif res_remaining <= res_target * sla_policy.at_risk_fraction:  # type: ignore[operator]
            res_status = SLAStatus.AT_RISK
        else:
            res_status = SLAStatus.WITHIN_TARGET

    if not is_contractual:
        warnings.append(
            "Internal example SLA target applied (non-contractual projection)."
        )

    return SLATargetEvaluation(
        policy_id=pol_id,
        policy_version=sla_policy.policy_version,
        policy_source=policy_source,
        is_contractual=is_contractual,
        applicable_priority=priority,
        response_target_minutes=resp_target,
        resolution_target_minutes=res_target,
        incident_opened_at=_iso_utc(opened),
        assessed_at=_iso_utc(now) or "",
        response_deadline=_iso_utc(resp_deadline),
        resolution_deadline=_iso_utc(res_deadline),
        acknowledged_at=_iso_utc(ack),
        resolved_at=_iso_utc(resolved),
        remaining_response_minutes=resp_remaining,
        remaining_resolution_minutes=res_remaining,
        response_status=resp_status,
        resolution_status=res_status,
        warnings=warnings,
    )
