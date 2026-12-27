"""Centralized, versioned incident classification taxonomy for Agent 01 (Step 1.3)."""

from enum import Enum

TAXONOMY_VERSION = "1.0.0"


class IncidentCategory(str, Enum):
    """Top-level incident classification categories."""

    COMPUTE = "COMPUTE"
    STORAGE = "STORAGE"
    NETWORK = "NETWORK"
    DATABASE = "DATABASE"
    APPLICATION = "APPLICATION"
    CONTAINER_ORCHESTRATION = "CONTAINER_ORCHESTRATION"
    SECURITY = "SECURITY"
    MESSAGING = "MESSAGING"
    CONFIGURATION = "CONFIGURATION"
    DEPLOYMENT = "DEPLOYMENT"
    INFRASTRUCTURE = "INFRASTRUCTURE"
    UNKNOWN = "UNKNOWN"


class IncidentSubcategory(str, Enum):
    """Machine-readable incident subcategories grouped under parent categories."""

    # COMPUTE
    HIGH_CPU = "HIGH_CPU"
    CPU_THROTTLING = "CPU_THROTTLING"
    HIGH_MEMORY = "HIGH_MEMORY"
    MEMORY_LEAK = "MEMORY_LEAK"
    OUT_OF_MEMORY = "OUT_OF_MEMORY"
    NODE_MEMORY_PRESSURE = "NODE_MEMORY_PRESSURE"
    HIGH_LOAD = "HIGH_LOAD"

    # STORAGE
    DISK_SPACE_EXHAUSTION = "DISK_SPACE_EXHAUSTION"
    HIGH_DISK_IO = "HIGH_DISK_IO"
    DISK_FAILURE = "DISK_FAILURE"
    FILESYSTEM_ERROR = "FILESYSTEM_ERROR"
    STORAGE_LATENCY = "STORAGE_LATENCY"
    INODE_EXHAUSTION = "INODE_EXHAUSTION"

    # NETWORK
    NETWORK_UNREACHABLE = "NETWORK_UNREACHABLE"
    HIGH_LATENCY = "HIGH_LATENCY"
    PACKET_LOSS = "PACKET_LOSS"
    DNS_FAILURE = "DNS_FAILURE"
    CONNECTION_TIMEOUT = "CONNECTION_TIMEOUT"
    CONNECTION_REFUSED = "CONNECTION_REFUSED"
    BANDWIDTH_SATURATION = "BANDWIDTH_SATURATION"

    # DATABASE
    CONNECTION_POOL_EXHAUSTION = "CONNECTION_POOL_EXHAUSTION"
    QUERY_TIMEOUT = "QUERY_TIMEOUT"
    REPLICATION_LAG = "REPLICATION_LAG"
    DATABASE_UNAVAILABLE = "DATABASE_UNAVAILABLE"
    DEADLOCK = "DEADLOCK"
    SLOW_QUERY = "SLOW_QUERY"
    DATABASE_LOCK_CONTENTION = "DATABASE_LOCK_CONTENTION"

    # APPLICATION
    APPLICATION_CRASH = "APPLICATION_CRASH"
    HTTP_5XX_ERROR = "HTTP_5XX_ERROR"
    HTTP_4XX_ERROR = "HTTP_4XX_ERROR"
    APPLICATION_TIMEOUT = "APPLICATION_TIMEOUT"
    APPLICATION_UNAVAILABLE = "APPLICATION_UNAVAILABLE"
    DEPENDENCY_FAILURE = "DEPENDENCY_FAILURE"
    HIGH_ERROR_RATE = "HIGH_ERROR_RATE"
    HIGH_GC_LATENCY = "HIGH_GC_LATENCY"

    # CONTAINER_ORCHESTRATION
    POD_CRASH_LOOP = "POD_CRASH_LOOP"
    POD_EVICTION = "POD_EVICTION"
    IMAGE_PULL_FAILURE = "IMAGE_PULL_FAILURE"
    NODE_NOT_READY = "NODE_NOT_READY"
    SCHEDULING_FAILURE = "SCHEDULING_FAILURE"
    CONTAINER_RESTART = "CONTAINER_RESTART"
    FAILED_HEALTH_PROBE = "FAILED_HEALTH_PROBE"

    # SECURITY
    AUTHENTICATION_FAILURE = "AUTHENTICATION_FAILURE"
    AUTHORIZATION_FAILURE = "AUTHORIZATION_FAILURE"
    SUSPICIOUS_LOGIN = "SUSPICIOUS_LOGIN"
    CERTIFICATE_EXPIRATION = "CERTIFICATE_EXPIRATION"
    TLS_HANDSHAKE_FAILURE = "TLS_HANDSHAKE_FAILURE"
    REPORTED_SECURITY_ALERT = "REPORTED_SECURITY_ALERT"

    # MESSAGING
    CONSUMER_LAG = "CONSUMER_LAG"
    QUEUE_BACKLOG = "QUEUE_BACKLOG"
    BROKER_UNAVAILABLE = "BROKER_UNAVAILABLE"
    MESSAGE_DELIVERY_FAILURE = "MESSAGE_DELIVERY_FAILURE"

    # CONFIGURATION
    CONFIGURATION_ERROR = "CONFIGURATION_ERROR"
    PERMISSION_ERROR = "PERMISSION_ERROR"
    CONFIGURATION_DRIFT = "CONFIGURATION_DRIFT"
    MISSING_CONFIGURATION = "MISSING_CONFIGURATION"

    # DEPLOYMENT
    DEPLOYMENT_FAILURE = "DEPLOYMENT_FAILURE"
    RELEASE_REGRESSION = "RELEASE_REGRESSION"
    ROLLOUT_FAILURE = "ROLLOUT_FAILURE"

    # INFRASTRUCTURE
    HOST_UNAVAILABLE = "HOST_UNAVAILABLE"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    HARDWARE_FAILURE = "HARDWARE_FAILURE"
    INFRASTRUCTURE_DEPENDENCY_FAILURE = "INFRASTRUCTURE_DEPENDENCY_FAILURE"

    # UNKNOWN
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    UNRECOGNIZED_INCIDENT = "UNRECOGNIZED_INCIDENT"
    AMBIGUOUS_CLASSIFICATION = "AMBIGUOUS_CLASSIFICATION"


CATEGORY_DISPLAY_NAMES: dict[IncidentCategory, str] = {
    IncidentCategory.COMPUTE: "Compute",
    IncidentCategory.STORAGE: "Storage",
    IncidentCategory.NETWORK: "Network",
    IncidentCategory.DATABASE: "Database",
    IncidentCategory.APPLICATION: "Application",
    IncidentCategory.CONTAINER_ORCHESTRATION: "Container Orchestration",
    IncidentCategory.SECURITY: "Security",
    IncidentCategory.MESSAGING: "Messaging",
    IncidentCategory.CONFIGURATION: "Configuration",
    IncidentCategory.DEPLOYMENT: "Deployment",
    IncidentCategory.INFRASTRUCTURE: "Infrastructure",
    IncidentCategory.UNKNOWN: "Unknown",
}

CATEGORY_SUBCATEGORIES: dict[IncidentCategory, frozenset[IncidentSubcategory]] = {
    IncidentCategory.COMPUTE: frozenset(
        {
            IncidentSubcategory.HIGH_CPU,
            IncidentSubcategory.CPU_THROTTLING,
            IncidentSubcategory.HIGH_MEMORY,
            IncidentSubcategory.MEMORY_LEAK,
            IncidentSubcategory.OUT_OF_MEMORY,
            IncidentSubcategory.NODE_MEMORY_PRESSURE,
            IncidentSubcategory.HIGH_LOAD,
        }
    ),
    IncidentCategory.STORAGE: frozenset(
        {
            IncidentSubcategory.DISK_SPACE_EXHAUSTION,
            IncidentSubcategory.HIGH_DISK_IO,
            IncidentSubcategory.DISK_FAILURE,
            IncidentSubcategory.FILESYSTEM_ERROR,
            IncidentSubcategory.STORAGE_LATENCY,
            IncidentSubcategory.INODE_EXHAUSTION,
        }
    ),
    IncidentCategory.NETWORK: frozenset(
        {
            IncidentSubcategory.NETWORK_UNREACHABLE,
            IncidentSubcategory.HIGH_LATENCY,
            IncidentSubcategory.PACKET_LOSS,
            IncidentSubcategory.DNS_FAILURE,
            IncidentSubcategory.CONNECTION_TIMEOUT,
            IncidentSubcategory.CONNECTION_REFUSED,
            IncidentSubcategory.BANDWIDTH_SATURATION,
        }
    ),
    IncidentCategory.DATABASE: frozenset(
        {
            IncidentSubcategory.CONNECTION_POOL_EXHAUSTION,
            IncidentSubcategory.QUERY_TIMEOUT,
            IncidentSubcategory.REPLICATION_LAG,
            IncidentSubcategory.DATABASE_UNAVAILABLE,
            IncidentSubcategory.DEADLOCK,
            IncidentSubcategory.SLOW_QUERY,
            IncidentSubcategory.DATABASE_LOCK_CONTENTION,
        }
    ),
    IncidentCategory.APPLICATION: frozenset(
        {
            IncidentSubcategory.APPLICATION_CRASH,
            IncidentSubcategory.HTTP_5XX_ERROR,
            IncidentSubcategory.HTTP_4XX_ERROR,
            IncidentSubcategory.APPLICATION_TIMEOUT,
            IncidentSubcategory.APPLICATION_UNAVAILABLE,
            IncidentSubcategory.DEPENDENCY_FAILURE,
            IncidentSubcategory.HIGH_ERROR_RATE,
            IncidentSubcategory.HIGH_GC_LATENCY,
        }
    ),
    IncidentCategory.CONTAINER_ORCHESTRATION: frozenset(
        {
            IncidentSubcategory.POD_CRASH_LOOP,
            IncidentSubcategory.POD_EVICTION,
            IncidentSubcategory.IMAGE_PULL_FAILURE,
            IncidentSubcategory.NODE_NOT_READY,
            IncidentSubcategory.SCHEDULING_FAILURE,
            IncidentSubcategory.CONTAINER_RESTART,
            IncidentSubcategory.FAILED_HEALTH_PROBE,
        }
    ),
    IncidentCategory.SECURITY: frozenset(
        {
            IncidentSubcategory.AUTHENTICATION_FAILURE,
            IncidentSubcategory.AUTHORIZATION_FAILURE,
            IncidentSubcategory.SUSPICIOUS_LOGIN,
            IncidentSubcategory.CERTIFICATE_EXPIRATION,
            IncidentSubcategory.TLS_HANDSHAKE_FAILURE,
            IncidentSubcategory.REPORTED_SECURITY_ALERT,
        }
    ),
    IncidentCategory.MESSAGING: frozenset(
        {
            IncidentSubcategory.CONSUMER_LAG,
            IncidentSubcategory.QUEUE_BACKLOG,
            IncidentSubcategory.BROKER_UNAVAILABLE,
            IncidentSubcategory.MESSAGE_DELIVERY_FAILURE,
        }
    ),
    IncidentCategory.CONFIGURATION: frozenset(
        {
            IncidentSubcategory.CONFIGURATION_ERROR,
            IncidentSubcategory.PERMISSION_ERROR,
            IncidentSubcategory.CONFIGURATION_DRIFT,
            IncidentSubcategory.MISSING_CONFIGURATION,
        }
    ),
    IncidentCategory.DEPLOYMENT: frozenset(
        {
            IncidentSubcategory.DEPLOYMENT_FAILURE,
            IncidentSubcategory.RELEASE_REGRESSION,
            IncidentSubcategory.ROLLOUT_FAILURE,
        }
    ),
    IncidentCategory.INFRASTRUCTURE: frozenset(
        {
            IncidentSubcategory.HOST_UNAVAILABLE,
            IncidentSubcategory.SERVICE_UNAVAILABLE,
            IncidentSubcategory.HARDWARE_FAILURE,
            IncidentSubcategory.INFRASTRUCTURE_DEPENDENCY_FAILURE,
        }
    ),
    IncidentCategory.UNKNOWN: frozenset(
        {
            IncidentSubcategory.INSUFFICIENT_EVIDENCE,
            IncidentSubcategory.UNRECOGNIZED_INCIDENT,
            IncidentSubcategory.AMBIGUOUS_CLASSIFICATION,
        }
    ),
}

SUBCATEGORY_TO_CATEGORY: dict[IncidentSubcategory, IncidentCategory] = {
    sub: cat
    for cat, subs in CATEGORY_SUBCATEGORIES.items()
    for sub in subs
}

SUBCATEGORY_DISPLAY_NAMES: dict[IncidentSubcategory, str] = {
    sub: sub.value.replace("_", " ").title()
    .replace("Cpu", "CPU")
    .replace("Dns", "DNS")
    .replace("Gc", "GC")
    .replace("Http 5Xx", "HTTP 5xx")
    .replace("Http 4Xx", "HTTP 4xx")
    .replace("Io", "I/O")
    .replace("Tls", "TLS")
    for sub in IncidentSubcategory
}


def validate_taxonomy_pair(
    category: IncidentCategory | str,
    subcategory: IncidentSubcategory | str,
) -> tuple[IncidentCategory, IncidentSubcategory]:
    """Validate that a category/subcategory pair exists and belongs together."""
    cat = category if isinstance(category, IncidentCategory) else IncidentCategory(str(category))
    sub = (
        subcategory
        if isinstance(subcategory, IncidentSubcategory)
        else IncidentSubcategory(str(subcategory))
    )
    if sub not in CATEGORY_SUBCATEGORIES[cat]:
        raise ValueError(
            f"Subcategory '{sub.value}' does not belong to category '{cat.value}'."
        )
    return cat, sub


def get_category_display_name(category: IncidentCategory) -> str:
    return CATEGORY_DISPLAY_NAMES[category]


def get_subcategory_display_name(subcategory: IncidentSubcategory) -> str:
    return SUBCATEGORY_DISPLAY_NAMES[subcategory]
