"""Exact duplicate detection via verified source event, occurrence, or complete fingerprints."""

from agents.triage.deduplication.enums import (
    DeduplicationMatchMethod,
    FingerprintType,
)
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.schemas import (
    FingerprintBundle,
    ResolvedIdentity,
)


def detect_exact_match(
    *,
    incoming_identity: ResolvedIdentity,
    incoming_fps: FingerprintBundle,
    candidate_identity: ResolvedIdentity,
    candidate_fps: FingerprintBundle,
    policy: DeduplicationPolicy,
) -> tuple[DeduplicationMatchMethod | None, FingerprintType | None, bool, str]:
    """Return (match_method, fp_type, is_source_event_replay, explanation).

    Never treats identical alert_condition hashes across different firing
    episodes or different source namespaces as unconditional exact duplicates.
    """
    # Path 1: Immutable source event identity within identical source + integration namespace
    if (
        incoming_fps.source_event is not None
        and candidate_fps.source_event is not None
        and incoming_fps.source_event.fingerprint_hash == candidate_fps.source_event.fingerprint_hash
        and incoming_identity.source_system == candidate_identity.source_system
        and incoming_identity.source_system in policy.immutable_event_id_sources
        and (incoming_identity.source_integration_id or "__default__")
        == (candidate_identity.source_integration_id or "__default__")
    ):
        return (
            DeduplicationMatchMethod.SOURCE_EVENT_REPLAY,
            FingerprintType.SOURCE_EVENT,
            True,
            f"Verified immutable source_event fingerprint matched within '{incoming_identity.source_system}' namespace.",
        )

    # Path 2: Complete occurrence identity fingerprint
    if (
        incoming_fps.occurrence is not None
        and candidate_fps.occurrence is not None
        and incoming_fps.occurrence.fingerprint_hash == candidate_fps.occurrence.fingerprint_hash
        and incoming_fps.occurrence.completeness >= 0.75
    ):
        return (
            DeduplicationMatchMethod.OCCURRENCE_IDENTITY,
            FingerprintType.OCCURRENCE,
            False,
            "Verified occurrence identity fingerprint matched for the same incident episode.",
        )

    # NOTE: incident_signature / alert_condition hashes alone are NOT unconditional
    # exact duplicates when occurrence continuity is unverified; they feed candidate
    # retrieval and weighted similarity scoring (NEAR_DUPLICATE / POSSIBLE_DUPLICATE).
    return None, None, False, ""
