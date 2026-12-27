"""Canonical, versioned SHA-256 incident fingerprint generator (Step 1.5)."""

import hashlib
import json
from typing import Any

from agents.triage.deduplication.enums import FingerprintType
from agents.triage.deduplication.schemas import (
    FINGERPRINT_VERSION,
    FingerprintBundle,
    FingerprintRecord,
    ResolvedIdentity,
)
from agents.triage.deduplication.text_normalizer import normalize_symptom_text


def _sha256_canonical(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def generate_fingerprints(
    identity: ResolvedIdentity,
    *,
    title: str | None = None,
    fingerprint_version: str = FINGERPRINT_VERSION,
) -> FingerprintBundle:
    """Generate distinct versioned SHA-256 fingerprints excluding volatile/secret fields."""
    # A. Source Event Identity Fingerprint (includes namespace/integration to isolate sources)
    source_event_fp: FingerprintRecord | None = None
    if identity.source_event_id and identity.source_system != "unknown":
        se_payload: dict[str, Any] = {
            "fingerprint_version": fingerprint_version,
            "fingerprint_type": FingerprintType.SOURCE_EVENT.value,
            "scope": identity.authorized_scope_id,
            "source_system": identity.source_system,
            "source_integration_id": identity.source_integration_id or "__default__",
            "source_event_id": identity.source_event_id,
        }
        completeness = 1.0 if identity.source_integration_id else 0.85
        source_event_fp = FingerprintRecord(
            fingerprint_type=FingerprintType.SOURCE_EVENT,
            fingerprint_version=fingerprint_version,
            fingerprint_hash=_sha256_canonical(se_payload),
            completeness=completeness,
            provenance=identity.provenance.get("source_event_id", "normalized_incident"),
            fields_included=sorted(se_payload.keys()),
        )

    # B. Alert Condition Fingerprint (identifies condition, NOT necessarily one episode)
    # Exclude unverified/inferred text-derived resource or environment from exact hash keys.
    verified_env = identity.environment if identity.environment_verified else None
    verified_res = identity.resource_identity if identity.resource_verified else None
    alert_condition_fp: FingerprintRecord | None = None
    anchor_fields = [
        verified_env,
        identity.service_identity,
        verified_res,
        identity.alert_name,
    ]
    present_anchors = sum(1 for v in anchor_fields if v)
    if identity.alert_name and present_anchors >= 2:
        ac_payload: dict[str, Any] = {
            "fingerprint_version": fingerprint_version,
            "fingerprint_type": FingerprintType.ALERT_CONDITION.value,
            "scope": identity.authorized_scope_id,
            "source_system": identity.source_system,
            "source_integration_id": identity.source_integration_id or "__default__",
            "environment": verified_env,
            "cluster": identity.cluster,
            "namespace": identity.namespace,
            "service": identity.service_identity,
            "resource": verified_res,
            "alert_name": identity.alert_name.lower(),
            "stable_labels": dict(sorted(identity.stable_labels.items())),
        }
        alert_condition_fp = FingerprintRecord(
            fingerprint_type=FingerprintType.ALERT_CONDITION,
            fingerprint_version=fingerprint_version,
            fingerprint_hash=_sha256_canonical(ac_payload),
            completeness=round(present_anchors / 4.0, 4),
            provenance="resolved_identity:structured",
            fields_included=[k for k, v in sorted(ac_payload.items()) if v is not None and v != {}],
        )

    # C. Incident Signature Fingerprint (requires reliable service/resource + symptom/subcategory)
    incident_sig_fp: FingerprintRecord | None = None
    _, title_tokens, _ = normalize_symptom_text(title)
    sig_parts = sorted(set(title_tokens[:12]))
    has_symptom_or_class = bool(
        identity.classification_subcategory or identity.error_codes or identity.http_status_codes or len(sig_parts) >= 2
    )
    has_identity_anchor = bool(identity.service_identity or verified_res)
    if has_identity_anchor and has_symptom_or_class:
        is_payload: dict[str, Any] = {
            "fingerprint_version": fingerprint_version,
            "fingerprint_type": FingerprintType.INCIDENT_SIGNATURE.value,
            "scope": identity.authorized_scope_id,
            "environment": verified_env,
            "service": identity.service_identity,
            "resource": verified_res,
            "classification_subcategory": identity.classification_subcategory,
            "error_codes": sorted(identity.error_codes),
            "http_status_codes": sorted(identity.http_status_codes),
            "symptom_tokens": sig_parts,
        }
        filled = sum(
            1
            for v in (
                verified_env,
                identity.service_identity,
                verified_res,
                identity.classification_subcategory,
                identity.error_codes or identity.http_status_codes,
                sig_parts,
            )
            if v
        )
        incident_sig_fp = FingerprintRecord(
            fingerprint_type=FingerprintType.INCIDENT_SIGNATURE,
            fingerprint_version=fingerprint_version,
            fingerprint_hash=_sha256_canonical(is_payload),
            completeness=round(filled / 6.0, 4),
            provenance="resolved_identity:structured+normalized_symptom",
            fields_included=[k for k, v in sorted(is_payload.items()) if v is not None and v != []],
        )

    # D. Occurrence Identity Fingerprint (when source supplies an explicit episode ID)
    occurrence_fp: FingerprintRecord | None = None
    if identity.occurrence_id:
        occ_payload: dict[str, Any] = {
            "fingerprint_version": fingerprint_version,
            "fingerprint_type": FingerprintType.OCCURRENCE.value,
            "scope": identity.authorized_scope_id,
            "source_system": identity.source_system,
            "source_integration_id": identity.source_integration_id or "__default__",
            "occurrence_id": identity.occurrence_id,
            "service": identity.service_identity,
            "resource": identity.resource_identity,
        }
        occurrence_fp = FingerprintRecord(
            fingerprint_type=FingerprintType.OCCURRENCE,
            fingerprint_version=fingerprint_version,
            fingerprint_hash=_sha256_canonical(occ_payload),
            completeness=1.0 if (identity.service_identity and identity.resource_identity) else 0.75,
            provenance=identity.provenance.get("occurrence_id", "metadata"),
            fields_included=[k for k, v in sorted(occ_payload.items()) if v is not None],
        )

    return FingerprintBundle(
        source_event=source_event_fp,
        alert_condition=alert_condition_fp,
        incident_signature=incident_sig_fp,
        occurrence=occurrence_fp,
    )


def fingerprint_bundle_to_rows(
    identity: ResolvedIdentity,
    bundle: FingerprintBundle,
) -> list[dict[str, Any]]:
    """Convert generated FingerprintBundle into repository upsert rows."""
    rows: list[dict[str, Any]] = []
    for fp in (bundle.source_event, bundle.alert_condition, bundle.incident_signature, bundle.occurrence):
        if fp is None:
            continue
        rows.append(
            {
                "incident_id": identity.incident_id,
                "authorized_scope_id": identity.authorized_scope_id,
                "fingerprint_type": fp.fingerprint_type.value,
                "fingerprint_version": fp.fingerprint_version,
                "fingerprint_hash": fp.fingerprint_hash,
                "fingerprint_completeness": fp.completeness,
                "identity_provenance": fp.provenance,
                "source_system": identity.source_system,
                "source_integration_id": identity.source_integration_id,
                "environment": identity.environment,
                "service_identity": identity.service_identity,
                "resource_identity": identity.resource_identity,
                "occurrence_timestamp": identity.occurred_at,
            }
        )
    return rows
