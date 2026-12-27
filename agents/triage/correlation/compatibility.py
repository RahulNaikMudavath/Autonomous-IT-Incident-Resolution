"""Mandatory four-valued compatibility validator for Step 1.6 correlation."""

from dataclasses import dataclass

from agents.triage.correlation.context_resolver import (
    CandidateIncidentContext,
    CorrelationContext,
)
from agents.triage.correlation.enums import CompatibilityOutcome
from agents.triage.correlation.schemas import (
    CompatibilityCheckResult,
    RejectedCandidateDiagnostic,
)


@dataclass(frozen=True)
class CompatibilityDecision:
    eligible: bool
    checks: tuple[CompatibilityCheckResult, ...]
    rejection: RejectedCandidateDiagnostic | None
    cross_environment: bool


class CorrelationCompatibilityValidator:
    """Enforces scope isolation, self-exclusion, duplicate-safety, and cross-env rules."""

    def validate(
        self,
        *,
        context: CorrelationContext,
        candidate: CandidateIncidentContext,
        has_authorized_shared_dependency_or_topology: bool = False,
    ) -> CompatibilityDecision:
        checks: list[CompatibilityCheckResult] = []
        curr_id = context.current_incident.incident_id
        cand_id = candidate.incident_id

        # 1. Self-relationship guard
        if cand_id == curr_id:
            chk = CompatibilityCheckResult(
                rule_id="CORR_CMP_SELF",
                check_name="self_relationship",
                outcome=CompatibilityOutcome.INCOMPATIBLE,
                hard_block=True,
                detail="An incident cannot correlate with itself.",
            )
            checks.append(chk)
            return CompatibilityDecision(
                eligible=False,
                checks=tuple(checks),
                rejection=RejectedCandidateDiagnostic(
                    candidate_incident_id=cand_id,
                    compatibility_check=chk.check_name,
                    reason_code="SELF_RELATIONSHIP",
                    applied_rule_ids=[chk.rule_id],
                    explanation=chk.detail,
                ),
                cross_environment=False,
            )

        # 2. Authorization scope isolation (never reveal unauthorized IDs in diagnostics!)
        if candidate.authorized_scope_id != context.authorized_scope_id:
            chk = CompatibilityCheckResult(
                rule_id="CORR_CMP_SCOPE",
                check_name="authorization_scope",
                outcome=CompatibilityOutcome.INCOMPATIBLE,
                hard_block=True,
                detail="Candidate is outside authorized scope.",
            )
            checks.append(chk)
            return CompatibilityDecision(
                eligible=False,
                checks=tuple(checks),
                rejection=None,  # Suppress unauthorized identifier completely
                cross_environment=False,
            )

        # 3. Confirmed duplicate occurrence exclusion (avoid inflating correlation groups)
        if cand_id in context.confirmed_duplicate_ids:
            chk = CompatibilityCheckResult(
                rule_id="CORR_CMP_CONFIRMED_DUP",
                check_name="duplicate_occurrence",
                outcome=CompatibilityOutcome.INCOMPATIBLE,
                hard_block=True,
                detail="Candidate is a confirmed duplicate occurrence of the current incident.",
            )
            checks.append(chk)
            return CompatibilityDecision(
                eligible=False,
                checks=tuple(checks),
                rejection=RejectedCandidateDiagnostic(
                    candidate_incident_id=cand_id,
                    compatibility_check=chk.check_name,
                    reason_code="CONFIRMED_DUPLICATE_EXCLUDED",
                    applied_rule_ids=[chk.rule_id],
                    explanation=chk.detail,
                ),
                cross_environment=False,
            )

        # 4. Environment compatibility (block cross-env unless authorized shared dependency/topology)
        curr_env = context.current_identity.environment
        cand_env = candidate.identity.environment
        cross_env = False
        if curr_env and cand_env and curr_env.lower() != cand_env.lower():
            cross_env = True
            if not has_authorized_shared_dependency_or_topology:
                chk = CompatibilityCheckResult(
                    rule_id="CORR_CMP_ENV",
                    check_name="environment_compatibility",
                    outcome=CompatibilityOutcome.INCOMPATIBLE,
                    hard_block=True,
                    detail=(
                        f"Different environments ('{curr_env}' vs '{cand_env}') without an "
                        "authorized shared dependency or topology relationship."
                    ),
                )
                checks.append(chk)
                return CompatibilityDecision(
                    eligible=False,
                    checks=tuple(checks),
                    rejection=RejectedCandidateDiagnostic(
                        candidate_incident_id=cand_id,
                        compatibility_check=chk.check_name,
                        reason_code="CROSS_ENVIRONMENT_NO_SHARED_LINK",
                        applied_rule_ids=[chk.rule_id],
                        contradictory_evidence=[f"env:{curr_env} != env:{cand_env}"],
                        explanation=chk.detail,
                    ),
                    cross_environment=True,
                )
            checks.append(
                CompatibilityCheckResult(
                    rule_id="CORR_CMP_ENV",
                    check_name="environment_compatibility",
                    outcome=CompatibilityOutcome.COMPATIBLE,
                    hard_block=False,
                    detail=(
                        f"Cross-environment ('{curr_env}' vs '{cand_env}') permitted via "
                        "authorized shared dependency/topology link."
                    ),
                )
            )
        elif not curr_env or not cand_env:
            checks.append(
                CompatibilityCheckResult(
                    rule_id="CORR_CMP_ENV",
                    check_name="environment_compatibility",
                    outcome=CompatibilityOutcome.UNKNOWN,
                    hard_block=False,
                    detail="One or both incidents lack an explicit environment attribute.",
                )
            )
        else:
            checks.append(
                CompatibilityCheckResult(
                    rule_id="CORR_CMP_ENV",
                    check_name="environment_compatibility",
                    outcome=CompatibilityOutcome.COMPATIBLE,
                    hard_block=False,
                    detail=f"Matching environment '{curr_env}'.",
                )
            )

        # 5. Lifecycle compatibility: resolved incidents remain eligible for historical correlation
        if candidate.is_resolved:
            checks.append(
                CompatibilityCheckResult(
                    rule_id="CORR_CMP_LIFECYCLE",
                    check_name="lifecycle_compatibility",
                    outcome=CompatibilityOutcome.COMPATIBLE,
                    hard_block=False,
                    detail="Resolved historical candidate remains eligible subject to temporal interval.",
                )
            )
        else:
            checks.append(
                CompatibilityCheckResult(
                    rule_id="CORR_CMP_LIFECYCLE",
                    check_name="lifecycle_compatibility",
                    outcome=CompatibilityOutcome.COMPATIBLE,
                    hard_block=False,
                    detail="Active candidate is lifecycle-compatible.",
                )
            )

        return CompatibilityDecision(
            eligible=True,
            checks=tuple(checks),
            rejection=None,
            cross_environment=cross_env,
        )
