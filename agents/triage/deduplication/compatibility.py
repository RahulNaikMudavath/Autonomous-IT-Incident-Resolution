"""Mandatory safety and compatibility checks that similarity scores can never override."""

from agents.triage.deduplication.enums import LifecycleGroup
from agents.triage.deduplication.schemas import CompatibilityCheck, ResolvedIdentity


def validate_compatibility(
    incoming: ResolvedIdentity,
    candidate: ResolvedIdentity,
    *,
    temporal_compatible: bool,
    temporal_detail: str,
    same_verified_occurrence: bool = False,
) -> tuple[bool, list[CompatibilityCheck], list[str], list[str]]:
    """Evaluate hard safety rules and return (all_passed, checks, matched_fields, differing_fields)."""
    checks: list[CompatibilityCheck] = []
    matched: list[str] = []
    differing: list[str] = []

    # 1. Self-match prevention
    is_self = incoming.incident_id == candidate.incident_id
    checks.append(
        CompatibilityCheck(
            rule_id="SAFE_NOT_SELF",
            passed=not is_self,
            hard_block=True,
            detail="Candidate must differ from incoming incident ID." if is_self else "Distinct incident IDs.",
        )
    )

    # 2. Authorized scope isolation
    same_scope = incoming.authorized_scope_id == candidate.authorized_scope_id
    checks.append(
        CompatibilityCheck(
            rule_id="SAFE_SCOPE_MATCH",
            passed=same_scope,
            hard_block=True,
            detail="Authorized scopes match." if same_scope else "Different authorized tenant/scope.",
        )
    )

    # 3. Verified environment compatibility
    if incoming.environment and candidate.environment:
        env_ok = incoming.environment == candidate.environment
        if env_ok:
            matched.append("environment")
        else:
            differing.append("environment")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_ENV_COMPATIBLE",
                passed=env_ok,
                hard_block=bool(incoming.environment_verified and candidate.environment_verified),
                detail=(
                    f"Environments match ({incoming.environment})."
                    if env_ok
                    else f"Environment conflict ({incoming.environment} vs {candidate.environment})."
                ),
            )
        )
    else:
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_ENV_COMPATIBLE",
                passed=True,
                hard_block=False,
                detail="Environment missing on one or both records; not treated as a match.",
            )
        )

    # 4. Resource/host identity compatibility (hard block when both are verified/reported)
    if incoming.resource_identity and candidate.resource_identity:
        res_ok = incoming.resource_identity == candidate.resource_identity
        both_structured = bool(incoming.resource_verified and candidate.resource_verified)
        if res_ok:
            matched.append("resource_identity" if both_structured else "resource_identity_inferred")
        else:
            differing.append("resource_identity")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_RESOURCE_COMPATIBLE",
                passed=res_ok,
                hard_block=both_structured,
                detail=(
                    f"Resource identity matches ({incoming.resource_identity})."
                    if res_ok
                    else f"Resource identity conflict ({incoming.resource_identity} vs {candidate.resource_identity})."
                ),
            )
        )
    else:
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_RESOURCE_COMPATIBLE",
                passed=True,
                hard_block=False,
                detail="Resource identity missing on one or both records; not treated as a match.",
            )
        )

    # 5. Service identity record
    if incoming.service_identity and candidate.service_identity:
        if incoming.service_identity == candidate.service_identity:
            matched.append("service_identity")
        else:
            differing.append("service_identity")

    # 6. Alert name compatibility (when both present)
    if incoming.alert_name and candidate.alert_name:
        alert_ok = incoming.alert_name.lower() == candidate.alert_name.lower()
        if alert_ok:
            matched.append("alert_name")
        else:
            differing.append("alert_name")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_ALERT_CONDITION",
                passed=alert_ok,
                hard_block=True,
                detail=(
                    f"Alert condition matches ({incoming.alert_name})."
                    if alert_ok
                    else f"Different alert conditions ({incoming.alert_name} vs {candidate.alert_name})."
                ),
            )
        )

    # 7. Conflicting verified occurrence identifiers
    if incoming.occurrence_id and candidate.occurrence_id:
        occ_ok = incoming.occurrence_id == candidate.occurrence_id
        if occ_ok:
            matched.append("occurrence_id")
        else:
            differing.append("occurrence_id")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_OCCURRENCE_ID",
                passed=occ_ok,
                hard_block=True,
                detail="Occurrence IDs match." if occ_ok else "Different verified occurrence IDs.",
            )
        )

    # 8. Incompatible HTTP/error signatures
    if incoming.http_status_codes and candidate.http_status_codes:
        http_overlap = bool(set(incoming.http_status_codes) & set(candidate.http_status_codes))
        if not http_overlap:
            differing.append("http_status_codes")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_HTTP_SIGNATURE",
                passed=http_overlap,
                hard_block=True,
                detail=(
                    "HTTP status codes overlap."
                    if http_overlap
                    else f"Incompatible HTTP codes ({incoming.http_status_codes} vs {candidate.http_status_codes})."
                ),
            )
        )

    if incoming.error_codes and candidate.error_codes:
        err_overlap = bool(set(incoming.error_codes) & set(candidate.error_codes))
        if not err_overlap:
            differing.append("error_codes")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_ERROR_SIGNATURE",
                passed=err_overlap,
                hard_block=True,
                detail=(
                    "Error codes overlap."
                    if err_overlap
                    else f"Incompatible error codes ({incoming.error_codes} vs {candidate.error_codes})."
                ),
            )
        )

    # 9. Contradictory reliable classification subcategories (e.g. HIGH_CPU vs HIGH_MEMORY)
    if incoming.classification_subcategory and candidate.classification_subcategory:
        cls_ok = incoming.classification_subcategory == candidate.classification_subcategory
        if cls_ok:
            matched.append("classification_subcategory")
        else:
            differing.append("classification_subcategory")
        checks.append(
            CompatibilityCheck(
                rule_id="SAFE_CLASSIFICATION_COMPATIBLE",
                passed=cls_ok,
                hard_block=True,
                detail=(
                    f"Classification matches ({incoming.classification_subcategory})."
                    if cls_ok
                    else (
                        f"Different alert/symptom classification "
                        f"({incoming.classification_subcategory} vs {candidate.classification_subcategory})."
                    )
                ),
            )
        )

    # 10. Temporal & lifecycle compatibility (separate recovery episodes)
    checks.append(
        CompatibilityCheck(
            rule_id="SAFE_TEMPORAL_LIFECYCLE",
            passed=temporal_compatible,
            hard_block=not (
                candidate.lifecycle_group == LifecycleGroup.UNKNOWN and not same_verified_occurrence
            ),
            detail=temporal_detail,
        )
    )

    all_passed = all(c.passed for c in checks if c.hard_block)
    return all_passed, checks, matched, differing
