"""Typed enums and severity mapping for Step 1.4 Severity & Priority Assessment."""

from enum import Enum


class AssessmentSeverity(str, Enum):
    """Independent assessed severity taxonomy (distinct from DB ReportedSeverity)."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class ImpactLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class UrgencyLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class PriorityLevel(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    P5 = "P5"
    UNKNOWN = "UNKNOWN"


class ScopeLevel(str, Enum):
    NONE = "NONE"
    ISOLATED = "ISOLATED"
    LIMITED = "LIMITED"
    WIDESPREAD = "WIDESPREAD"
    GLOBAL = "GLOBAL"
    UNKNOWN = "UNKNOWN"


class EnvironmentLevel(str, Enum):
    PRODUCTION = "PRODUCTION"
    STAGING = "STAGING"
    DEVELOPMENT = "DEVELOPMENT"
    TEST = "TEST"
    UNKNOWN = "UNKNOWN"


class ServiceCriticalityTier(str, Enum):
    TIER_0 = "TIER_0"
    TIER_1 = "TIER_1"
    TIER_2 = "TIER_2"
    TIER_3 = "TIER_3"
    UNKNOWN = "UNKNOWN"


class AssessmentStatus(str, Enum):
    ASSESSED = "ASSESSED"
    PROVISIONAL = "PROVISIONAL"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    DISABLED = "DISABLED"


class AssessmentBasis(str, Enum):
    AT_INCIDENT_OPEN = "AT_INCIDENT_OPEN"
    CURRENT_STATE = "CURRENT_STATE"


class SLAStatus(str, Enum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"
    WITHIN_TARGET = "WITHIN_TARGET"
    AT_RISK = "AT_RISK"
    BREACHED = "BREACHED"
    MET = "MET"


class AssessmentConfidenceLevel(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"


class EvidenceType(str, Enum):
    DIRECT_OBSERVATION = "DIRECT_OBSERVATION"
    DERIVED_OBSERVATION = "DERIVED_OBSERVATION"
    SOURCE_REPORTED = "SOURCE_REPORTED"
    INFERRED_CONTEXT = "INFERRED_CONTEXT"
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    CONTRADICTORY_EVIDENCE = "CONTRADICTORY_EVIDENCE"
    STALE_EVIDENCE = "STALE_EVIDENCE"


class EvidenceTrustLevel(str, Enum):
    AUTHORITATIVE = "AUTHORITATIVE"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNTRUSTED = "UNTRUSTED"


REPORTED_TO_ASSESSED_SEVERITY: dict[str, AssessmentSeverity] = {
    "critical": AssessmentSeverity.CRITICAL,
    "high": AssessmentSeverity.HIGH,
    "medium": AssessmentSeverity.MEDIUM,
    "low": AssessmentSeverity.LOW,
    "info": AssessmentSeverity.INFO,
}

ASSESSED_TO_REPORTED_SEVERITY: dict[AssessmentSeverity, str] = {
    AssessmentSeverity.CRITICAL: "Critical",
    AssessmentSeverity.HIGH: "High",
    AssessmentSeverity.MEDIUM: "Medium",
    AssessmentSeverity.LOW: "Low",
}

SEVERITY_RANK: dict[AssessmentSeverity, int] = {
    AssessmentSeverity.UNKNOWN: -1,
    AssessmentSeverity.INFO: 0,
    AssessmentSeverity.LOW: 1,
    AssessmentSeverity.MEDIUM: 2,
    AssessmentSeverity.HIGH: 3,
    AssessmentSeverity.CRITICAL: 4,
}

PRIORITY_RANK: dict[PriorityLevel, int] = {
    PriorityLevel.UNKNOWN: -1,
    PriorityLevel.P5: 1,
    PriorityLevel.P4: 2,
    PriorityLevel.P3: 3,
    PriorityLevel.P2: 4,
    PriorityLevel.P1: 5,
}


def map_reported_severity(value: str | None) -> AssessmentSeverity | None:
    """Explicitly map existing DB/source reported severity without mutating it."""
    if not value:
        return None
    return REPORTED_TO_ASSESSED_SEVERITY.get(value.strip().lower())
