"""Typed enums for Step 1.5 Incident Deduplication."""

from enum import Enum


class DeduplicationDecision(str, Enum):
    EXACT_DUPLICATE = "EXACT_DUPLICATE"
    NEAR_DUPLICATE = "NEAR_DUPLICATE"
    POSSIBLE_DUPLICATE = "POSSIBLE_DUPLICATE"
    NOT_DUPLICATE = "NOT_DUPLICATE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    AMBIGUOUS = "AMBIGUOUS"
    DISABLED = "DISABLED"


class SourceEventStatus(str, Enum):
    NEW_EVENT = "NEW_EVENT"
    REPLAYED_EVENT = "REPLAYED_EVENT"
    REPEATED_OCCURRENCE = "REPEATED_OCCURRENCE"
    UNKNOWN = "UNKNOWN"


class FingerprintType(str, Enum):
    SOURCE_EVENT = "source_event"
    ALERT_CONDITION = "alert_condition"
    INCIDENT_SIGNATURE = "incident_signature"
    OCCURRENCE = "occurrence"


class LifecycleGroup(str, Enum):
    ACTIVE = "ACTIVE"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    MITIGATING = "MITIGATING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    UNKNOWN = "UNKNOWN"


class DeduplicationMatchMethod(str, Enum):
    SOURCE_EVENT_REPLAY = "SOURCE_EVENT_REPLAY"
    OCCURRENCE_IDENTITY = "OCCURRENCE_IDENTITY"
    EXACT_FINGERPRINT = "EXACT_FINGERPRINT"
    WEIGHTED_SIMILARITY = "WEIGHTED_SIMILARITY"
    NONE = "NONE"


class DeduplicationConfidenceLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"


class IdentityVerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    REPORTED = "REPORTED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class ResourceType(str, Enum):
    SERVICE = "SERVICE"
    HOST = "HOST"
    NODE = "NODE"
    POD = "POD"
    CONTAINER = "CONTAINER"
    DATABASE_INSTANCE = "DATABASE_INSTANCE"
    CACHE_INSTANCE = "CACHE_INSTANCE"
    KAFKA_TOPIC = "KAFKA_TOPIC"
    QUEUE = "QUEUE"
    CLUSTER = "CLUSTER"
    NAMESPACE = "NAMESPACE"
    GENERIC_RESOURCE = "GENERIC_RESOURCE"
    UNKNOWN = "UNKNOWN"


class RejectionReasonCode(str, Enum):
    RESOURCE_MISMATCH = "RESOURCE_MISMATCH"
    ENVIRONMENT_MISMATCH = "ENVIRONMENT_MISMATCH"
    CLASSIFICATION_INCOMPATIBLE = "CLASSIFICATION_INCOMPATIBLE"
    ALERT_CONDITION_MISMATCH = "ALERT_CONDITION_MISMATCH"
    OUTSIDE_TIME_WINDOW = "OUTSIDE_TIME_WINDOW"
    DIFFERENT_OCCURRENCE = "DIFFERENT_OCCURRENCE"
    LIFECYCLE_INCOMPATIBLE = "LIFECYCLE_INCOMPATIBLE"
    INSUFFICIENT_IDENTITY = "INSUFFICIENT_IDENTITY"
    BELOW_SIMILARITY_THRESHOLD = "BELOW_SIMILARITY_THRESHOLD"
    REMEDIATION_ONLY = "REMEDIATION_ONLY"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    ERROR_SIGNATURE_MISMATCH = "ERROR_SIGNATURE_MISMATCH"
    SELF_MATCH = "SELF_MATCH"


_STATUS_TO_LIFECYCLE: dict[str, LifecycleGroup] = {
    "investigating": LifecycleGroup.INVESTIGATING,
    "awaiting approval": LifecycleGroup.ACTIVE,
    "approved": LifecycleGroup.ACKNOWLEDGED,
    "executing": LifecycleGroup.MITIGATING,
    "validating": LifecycleGroup.MITIGATING,
    "escalated": LifecycleGroup.ACTIVE,
    "failed": LifecycleGroup.ACTIVE,
    "firing": LifecycleGroup.ACTIVE,
    "open": LifecycleGroup.ACTIVE,
    "active": LifecycleGroup.ACTIVE,
    "acknowledged": LifecycleGroup.ACKNOWLEDGED,
    "resolved": LifecycleGroup.RESOLVED,
    "rolled back": LifecycleGroup.RESOLVED,
    "closed": LifecycleGroup.CLOSED,
}

ACTIVE_LIFECYCLE_GROUPS: frozenset[LifecycleGroup] = frozenset(
    {
        LifecycleGroup.ACTIVE,
        LifecycleGroup.ACKNOWLEDGED,
        LifecycleGroup.INVESTIGATING,
        LifecycleGroup.MITIGATING,
    }
)


def map_lifecycle_group(status: str | None) -> LifecycleGroup:
    """Map existing AegisOps incident status strings without altering stored records."""
    if not status:
        return LifecycleGroup.UNKNOWN
    return _STATUS_TO_LIFECYCLE.get(status.strip().lower(), LifecycleGroup.UNKNOWN)
