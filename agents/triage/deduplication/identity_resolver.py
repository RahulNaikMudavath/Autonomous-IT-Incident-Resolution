"""Trusted, typed incident identity resolver with explicit provenance (Step 1.5.1).

Never reads metadata['supplemental_payload'], never hardcodes DEMO incident IDs
or resource names, and strictly separates VERIFIED, REPORTED, INFERRED, and UNKNOWN.
"""

import re

from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.feature_extractor import extract_features
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.deduplication.enums import (
    IdentityVerificationStatus,
    ResourceType,
    map_lifecycle_group,
)
from agents.triage.deduplication.schemas import ResolvedAttribute, ResolvedIdentity
from agents.triage.deduplication.text_normalizer import extract_technical_codes
from agents.triage.schemas import NormalizedIncident

# Generalizable extraction of resource target after "on <token>" in active title text.
# Requires hyphenated/digit-bearing technical identifier (e.g. web-03, prod-db-02,
# k8s-prod-09, cache-02, billing-events, payments-api, auth-worker).
_TITLE_RESOURCE_RE = re.compile(
    r"(?i)\b(?:on|for|affecting)\s+(?:the\s+|node\s+|host\s+|pod\s+|topic\s+|queue\s+|instance\s+)?([a-z][a-z0-9]*(?:-[a-z0-9]+)+\b)"
)
_EXCLUDED_TEXT_TOKENS: frozenset[str] = frozenset(
    {
        "read-only",
        "real-time",
        "long-running",
        "high-cpu",
        "low-latency",
        "post-fix",
        "non-prod",
        "in-progress",
        "all-regions",
    }
)


def _clean_opt(value: object, *, lower: bool = False) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped:
        return None
    return stripped.lower() if lower else stripped


def _infer_resource_type(
    token: str,
    *,
    title_lower: str,
    clf_subcategory: str | None,
) -> ResourceType:
    """Infer plausible ResourceType from classification context and generic token cues."""
    tl = token.lower()
    sub = (clf_subcategory or "").upper()

    if sub in ("NODE_MEMORY_PRESSURE", "NODE_NOT_READY") or re.search(r"(?:^|-)k8s(?:-|$)|(?:^|-)node(?:-|$)", tl):
        return ResourceType.NODE
    if sub in ("CONSUMER_LAG",) or "kafka" in title_lower or re.search(r"(?:^|-)(?:events|topic)(?:-|$)", tl):
        return ResourceType.KAFKA_TOPIC
    if sub in ("QUEUE_BACKLOG", "MESSAGE_DELIVERY_FAILURE") or re.search(r"(?:^|-)queue(?:-|$)", tl):
        return ResourceType.QUEUE
    if "redis" in title_lower or re.search(r"(?:^|-)(?:cache|redis)(?:-|$)", tl):
        return ResourceType.CACHE_INSTANCE
    if re.search(r"(?:^|-)(?:db|postgres|mysql|mongo|sql|database)(?:-|$)", tl):
        return ResourceType.DATABASE_INSTANCE
    if re.search(r"(?:^|-)(?:api|svc|service|proxy|gateway|worker|ingress)(?:-|$)", tl):
        return ResourceType.SERVICE
    if re.search(r"(?:^|-)(?:web|app|host|srv|server)-\d+$", tl) or re.search(r"-\d{2,}$", tl):
        return ResourceType.HOST
    return ResourceType.GENERIC_RESOURCE


def _extract_inferred_resource_from_title(
    incident: NormalizedIncident,
    *,
    clf_subcategory: str | None,
) -> ResolvedAttribute | None:
    """Extract an explicitly INFERRED resource candidate from active title text only."""
    features = extract_features(incident)
    active_title = features.title
    if not active_title:
        return None
    m = _TITLE_RESOURCE_RE.search(active_title)
    if not m:
        return None
    raw_token = m.group(1).strip()
    token_lower = raw_token.lower()
    if token_lower in _EXCLUDED_TEXT_TOKENS or len(token_lower) < 3:
        return None
    rtype = _infer_resource_type(
        token_lower,
        title_lower=active_title.lower(),
        clf_subcategory=clf_subcategory,
    )
    return ResolvedAttribute(
        value=token_lower,
        resource_type=rtype,
        source_field="title",
        resolution_method="text_extraction",
        trust_level="LOW",
        verification_status=IdentityVerificationStatus.INFERRED,
        evidence=m.group(0)[:120],
        reliability=0.45,
    )


def resolve_identity(
    incident: NormalizedIncident,
    *,
    authorized_scope_id: str = "default",
    classification: ClassificationResult | None = None,
    assessment: SeverityPriorityAssessment | None = None,
    identity_mappings: dict[str, str] | None = None,
) -> ResolvedIdentity:
    """Resolve trusted identity fields with explicit VERIFIED/REPORTED/INFERRED/UNKNOWN provenance."""
    provenance: dict[str, str] = {"incident_id": "normalized_incident"}
    labels = incident.labels or {}
    meta = incident.metadata or {}

    source_system = incident.source.strip().lower()
    provenance["source_system"] = "normalized_incident.source"

    source_integration_id = _clean_opt(
        meta.get("source_integration_id") or labels.get("integration_id") or labels.get("instance_id")
    )
    if source_integration_id:
        provenance["source_integration_id"] = (
            "metadata" if meta.get("source_integration_id") else "labels"
        )

    source_event_id = _clean_opt(incident.source_event_id, lower=False)
    if source_event_id:
        provenance["source_event_id"] = "normalized_incident.source_event_id"

    occurrence_id = _clean_opt(
        meta.get("occurrence_id") or labels.get("occurrence_id"),
        lower=False,
    )
    if occurrence_id:
        provenance["occurrence_id"] = "metadata" if meta.get("occurrence_id") else "labels"

    alert_name = _clean_opt(incident.alert_name or labels.get("alertname"))
    if alert_name:
        provenance["alert_name"] = (
            "normalized_incident.alert_name" if incident.alert_name else "labels.alertname"
        )

    clf_cat = (
        classification.category.value
        if classification is not None and classification.classification_status == "CLASSIFIED"
        else None
    )
    clf_sub = (
        classification.subcategory.value
        if classification is not None and classification.classification_status == "CLASSIFIED"
        else None
    )

    # Service identity (NEVER automatically classified as a hostname!)
    raw_service = _clean_opt(incident.service, lower=True)
    if raw_service:
        service_detail = ResolvedAttribute(
            value=raw_service,
            resource_type=ResourceType.SERVICE,
            source_field="normalized_incident.service",
            resolution_method="authoritative_field",
            trust_level="HIGH" if source_system == "database" else "MEDIUM",
            verification_status=(
                IdentityVerificationStatus.VERIFIED
                if source_system == "database"
                else IdentityVerificationStatus.REPORTED
            ),
            evidence=incident.service,
            reliability=0.90 if source_system == "database" else 0.70,
        )
        provenance["service_identity"] = "normalized_incident.service"
    else:
        service_detail = ResolvedAttribute()

    # Structured resource identities (precedence: explicit resource_id > pod/container/topic/queue/node > host > mapping > text inference)
    host_identity = _clean_opt(incident.host, lower=True)
    if host_identity:
        provenance["host_identity"] = "normalized_incident.host"
    pod_identity = _clean_opt(labels.get("pod") or labels.get("pod_name"), lower=True)
    cluster = _clean_opt(labels.get("cluster") or meta.get("cluster"), lower=True)
    namespace = _clean_opt(labels.get("namespace") or meta.get("namespace"), lower=True)
    region = _clean_opt(labels.get("region") or meta.get("region"), lower=True)

    resource_detail = ResolvedAttribute()
    if _clean_opt(meta.get("resource_id"), lower=True):
        val = _clean_opt(meta.get("resource_id"), lower=True)
        rt_raw = (_clean_opt(meta.get("resource_type"), lower=True) or "").upper()
        rtype = ResourceType(rt_raw) if rt_raw in ResourceType._value2member_map_ else ResourceType.GENERIC_RESOURCE
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=rtype,
            source_field="metadata.resource_id",
            resolution_method="authoritative_metadata",
            trust_level="AUTHORITATIVE",
            verification_status=IdentityVerificationStatus.VERIFIED,
            evidence=val,
            reliability=0.95,
        )
    elif _clean_opt(labels.get("resource_id"), lower=True):
        val = _clean_opt(labels.get("resource_id"), lower=True)
        rt_raw = (_clean_opt(labels.get("resource_type"), lower=True) or "").upper()
        rtype = ResourceType(rt_raw) if rt_raw in ResourceType._value2member_map_ else ResourceType.GENERIC_RESOURCE
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=rtype,
            source_field="labels.resource_id",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=val,
            reliability=0.85,
        )
    elif pod_identity:
        resource_detail = ResolvedAttribute(
            value=pod_identity,
            resource_type=ResourceType.POD,
            source_field="labels.pod",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=pod_identity,
            reliability=0.85,
        )
    elif _clean_opt(labels.get("container"), lower=True):
        val = _clean_opt(labels.get("container"), lower=True)
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=ResourceType.CONTAINER,
            source_field="labels.container",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=val,
            reliability=0.85,
        )
    elif _clean_opt(labels.get("node"), lower=True):
        val = _clean_opt(labels.get("node"), lower=True)
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=ResourceType.NODE,
            source_field="labels.node",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=val,
            reliability=0.85,
        )
    elif _clean_opt(labels.get("topic") or labels.get("kafka_topic"), lower=True):
        val = _clean_opt(labels.get("topic") or labels.get("kafka_topic"), lower=True)
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=ResourceType.KAFKA_TOPIC,
            source_field="labels.topic",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=val,
            reliability=0.85,
        )
    elif _clean_opt(labels.get("queue"), lower=True):
        val = _clean_opt(labels.get("queue"), lower=True)
        resource_detail = ResolvedAttribute(
            value=val,
            resource_type=ResourceType.QUEUE,
            source_field="labels.queue",
            resolution_method="monitoring_label",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=val,
            reliability=0.85,
        )
    elif host_identity:
        resource_detail = ResolvedAttribute(
            value=host_identity,
            resource_type=ResourceType.HOST,
            source_field="normalized_incident.host",
            resolution_method="structured_field",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.REPORTED,
            evidence=host_identity,
            reliability=0.85,
        )
    elif identity_mappings and raw_service and raw_service in identity_mappings:
        mapped_val = identity_mappings[raw_service].strip().lower()
        resource_detail = ResolvedAttribute(
            value=mapped_val,
            resource_type=ResourceType.GENERIC_RESOURCE,
            source_field="approved_identity_mapping",
            resolution_method="identity_mapping",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.VERIFIED,
            evidence=f"{raw_service}->{mapped_val}",
            reliability=0.90,
        )
    else:
        inferred = _extract_inferred_resource_from_title(incident, clf_subcategory=clf_sub)
        if inferred is not None:
            resource_detail = inferred

    if resource_detail.value:
        provenance["resource_identity"] = f"{resource_detail.source_field} ({resource_detail.verification_status.value})"

    # Environment resolution (strictly distinguish VERIFIED vs REPORTED vs INFERRED vs UNKNOWN)
    raw_env = _clean_opt(incident.environment, lower=True)
    if raw_env:
        env_detail = ResolvedAttribute(
            value=raw_env,
            source_field="normalized_incident.environment",
            resolution_method="structured_field",
            trust_level="HIGH",
            verification_status=IdentityVerificationStatus.VERIFIED,
            evidence=incident.environment,
            reliability=0.95,
        )
        provenance["environment"] = "normalized_incident.environment"
    elif assessment is not None and assessment.environment.value.value != "UNKNOWN":
        ev_val = assessment.environment.value.value.lower()
        is_ver = bool(assessment.environment.verified)
        env_detail = ResolvedAttribute(
            value=ev_val,
            source_field=f"assessment:{assessment.environment.source}",
            resolution_method="verified_lookup" if is_ver else "naming_inference",
            trust_level="HIGH" if is_ver else "LOW",
            verification_status=(
                IdentityVerificationStatus.VERIFIED
                if is_ver
                else IdentityVerificationStatus.INFERRED
            ),
            evidence=assessment.environment.notes or ev_val,
            reliability=0.90 if is_ver else 0.40,
        )
        provenance["environment"] = env_detail.source_field
    else:
        # Check text-derived resource name for naming inference (e.g. prod-db-02, k8s-prod-09)
        inferred_env_val: str | None = None
        if resource_detail.value:
            for env_name, pat in (
                ("production", r"(?:^|[-_])(prod|production|prd)(?:$|[-_\d])"),
                ("staging", r"(?:^|[-_])(staging|stage|stg|uat)(?:$|[-_\d])"),
                ("development", r"(?:^|[-_])(dev|development)(?:$|[-_\d])"),
                ("test", r"(?:^|[-_])(test|testing|qa)(?:$|[-_\d])"),
            ):
                if re.search(pat, resource_detail.value, re.IGNORECASE):
                    inferred_env_val = env_name
                    break
        if inferred_env_val:
            env_detail = ResolvedAttribute(
                value=inferred_env_val,
                source_field=f"naming_inference:{resource_detail.source_field}",
                resolution_method="naming_inference",
                trust_level="LOW",
                verification_status=IdentityVerificationStatus.INFERRED,
                evidence=resource_detail.value,
                reliability=0.40,
            )
            provenance["environment"] = env_detail.source_field
        else:
            env_detail = ResolvedAttribute()

    _STABLE_LABEL_KEYS = (
        "alertname", "app", "component", "device", "mountpoint",
        "instance", "job", "namespace", "cluster", "region", "pool", "topic",
    )
    stable_labels: dict[str, str] = {}
    for k in sorted(labels.keys()):
        kl = str(k).strip().lower()
        if kl in _STABLE_LABEL_KEYS and isinstance(labels[k], str):
            val = labels[k].strip()
            if val:
                stable_labels[kl] = val.lower()

    text_blob = " ".join(x for x in (incident.title, incident.description, *incident.logs[:10]) if x)
    error_codes, http_codes = extract_technical_codes(text_blob)

    return ResolvedIdentity(
        incident_id=incident.incident_id,
        authorized_scope_id=(authorized_scope_id or "default").strip() or "default",
        source_system=source_system,
        source_integration_id=source_integration_id,
        source_event_id=source_event_id,
        source_alert_fingerprint=source_event_id if source_system == "alertmanager" else None,
        occurrence_id=occurrence_id,
        alert_name=alert_name,
        service_identity=service_detail.value,
        host_identity=host_identity,
        resource_identity=resource_detail.value,
        resource_type=(
            resource_detail.resource_type.value
            if resource_detail.resource_type != ResourceType.UNKNOWN
            else None
        ),
        resource_verified=(
            resource_detail.verification_status
            in (IdentityVerificationStatus.VERIFIED, IdentityVerificationStatus.REPORTED)
        ),
        resource_verification_status=resource_detail.verification_status,
        environment=env_detail.value,
        environment_verified=(
            env_detail.verification_status == IdentityVerificationStatus.VERIFIED
        ),
        environment_verification_status=env_detail.verification_status,
        cluster=cluster,
        namespace=namespace,
        region=region,
        pod_identity=pod_identity,
        service_detail=service_detail,
        resource_detail=resource_detail,
        environment_detail=env_detail,
        lifecycle_group=map_lifecycle_group(incident.status),
        raw_status=incident.status,
        occurred_at=incident.occurred_at,
        classification_category=clf_cat,
        classification_subcategory=clf_sub,
        error_codes=error_codes,
        http_status_codes=http_codes,
        stable_labels=stable_labels,
        provenance=provenance,
        reported_severity=incident.reported_severity,
        assessed_severity=(
            assessment.assessed_severity.value if assessment is not None else None
        ),
        priority=(assessment.priority.value if assessment is not None else None),
    )
