"""Trusted correlation context resolver reusing Step 1.5 identity provenance."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Any

from agents.triage.assessment.schemas import SeverityPriorityAssessment
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.correlation.policy import CorrelationPolicy
from agents.triage.correlation.schemas import ChangeEvent, DependencyEdge, TopologyLink
from agents.triage.deduplication.identity_resolver import resolve_identity
from agents.triage.deduplication.schemas import DeduplicationResult, ResolvedIdentity
from agents.triage.deduplication.temporal import parse_utc
from agents.triage.normalizer import finalize_normalized_incident
from agents.triage.schemas import NormalizedIncident


@dataclass(frozen=True)
class CandidateIncidentContext:
    """Authoritative, read-only representation of a candidate incident."""

    incident_id: str
    authorized_scope_id: str
    normalized: NormalizedIncident
    identity: ResolvedIdentity
    occurred_at: datetime | None
    resolved_at: datetime | None
    raw_status: str | None
    is_resolved: bool
    classification_category: str | None
    classification_subcategory: str | None
    title: str
    description: str
    error_codes: tuple[str, ...]
    http_status_codes: tuple[str, ...]
    alert_name: str | None


@dataclass(frozen=True)
class CorrelationContext:
    """Trusted server-side context shared across all correlation components."""

    current_incident: NormalizedIncident
    current_identity: ResolvedIdentity
    current_occurred_at: datetime | None
    current_resolved_at: datetime | None
    current_classification: ClassificationResult | None
    current_assessment: SeverityPriorityAssessment | None
    current_deduplication: DeduplicationResult | None
    authorized_scope_id: str
    policy: CorrelationPolicy
    assessed_at: datetime
    dependency_edges: tuple[DependencyEdge, ...] = field(default_factory=tuple)
    topology_links: tuple[TopologyLink, ...] = field(default_factory=tuple)
    change_events: tuple[ChangeEvent, ...] = field(default_factory=tuple)
    confirmed_duplicate_ids: frozenset[str] = field(default_factory=frozenset)
    uncertain_duplicate_ids: frozenset[str] = field(default_factory=frozenset)
    canonical_representative_id: str | None = None


def _extract_recovery_timestamp(incident: NormalizedIncident, db_row: dict[str, Any] | None) -> datetime | None:
    if db_row and db_row.get("resolved_at"):
        return parse_utc(str(db_row["resolved_at"]))
    meta_resolved = incident.metadata.get("resolved_at")
    if isinstance(meta_resolved, str):
        return parse_utc(meta_resolved)
    return None


def _collect_dedup_sets(
    dedup: DeduplicationResult | None,
    *,
    current_incident_id: str | None = None,
) -> tuple[frozenset[str], frozenset[str], str | None]:
    if dedup is None:
        return frozenset(), frozenset(), None
    confirmed: set[str] = set()
    uncertain: set[str] = set()
    decision = dedup.decision.value
    if decision in ("EXACT_DUPLICATE", "NEAR_DUPLICATE"):
        for match in dedup.candidate_matches:
            if match.match_method.value in (
                "SOURCE_EVENT_REPLAY",
                "OCCURRENCE_IDENTITY",
                "EXACT_FINGERPRINT",
                "WEIGHTED_SIMILARITY",
            ):
                if match.incident_id:
                    confirmed.add(match.incident_id)
        if dedup.canonical_incident_id and dedup.canonical_incident_id != current_incident_id:
            confirmed.add(dedup.canonical_incident_id)
    elif decision in ("POSSIBLE_DUPLICATE", "AMBIGUOUS"):
        for match in dedup.candidate_matches:
            if match.incident_id:
                uncertain.add(match.incident_id)
    canonical = dedup.canonical_incident_id if dedup.canonical_incident_id else None
    return frozenset(confirmed), frozenset(uncertain), canonical


def build_candidate_context(
    row: dict[str, Any],
    *,
    authorized_scope_id: str = "default",
    classification_override: tuple[str | None, str | None] | None = None,
) -> CandidateIncidentContext:
    """Convert an authoritative SQLite incident row into CandidateIncidentContext."""
    raw_ev = row.get("evidence_json")
    ev: dict[str, Any] = {}
    if isinstance(raw_ev, str) and raw_ev.strip():
        try:
            parsed = json.loads(raw_ev)
            if isinstance(parsed, dict):
                ev = parsed
        except json.JSONDecodeError:
            ev = {}
    elif isinstance(raw_ev, dict):
        ev = raw_ev

    row_scope = str(row.get("scope_id") or row.get("authorized_scope_id") or authorized_scope_id)
    labels = ev.get("labels") if isinstance(ev.get("labels"), dict) else {}
    annotations = ev.get("annotations") if isinstance(ev.get("annotations"), dict) else {}
    raw_metrics = ev.get("metrics") if isinstance(ev.get("metrics"), list) else []
    raw_logs = ev.get("logs") if isinstance(ev.get("logs"), list) else []
    alert_name = row.get("alert_name") or ev.get("alert_name")
    env = row.get("environment") or labels.get("environment") or labels.get("env")
    host = row.get("host") or ev.get("host") or labels.get("host") or labels.get("instance")

    raw_sev = row.get("severity")
    sev_valid = raw_sev if raw_sev in ("Low", "Medium", "High", "Critical") else None
    norm = finalize_normalized_incident(
        incident_id=str(row["id"]),
        source="database",
        source_event_id=row.get("alert_fingerprint"),
        title=str(row.get("title") or row["id"]),
        description=str(row.get("summary_text") or row.get("title") or ""),
        service=row.get("service"),
        host=str(host) if host else None,
        environment=str(env) if env else None,
        alert_name=str(alert_name) if alert_name else None,
        reported_severity=sev_valid,
        status=row.get("status"),
        occurred_at=str(row["opened_at"]).replace(" UTC", "Z").replace(" ", "T")
        if row.get("opened_at")
        else None,
        labels=labels,
        annotations=annotations,
        metrics=raw_metrics,
        logs=raw_logs,
        metadata={"execution_mode": str(row.get("execution_mode") or "DEMO")},
    )
    identity = resolve_identity(norm, authorized_scope_id=row_scope)
    status_str = str(row.get("status") or "").strip()
    is_resolved = status_str.lower() in ("resolved", "closed", "rolled back")

    clf_cat: str | None = identity.classification_category
    clf_sub: str | None = identity.classification_subcategory
    if classification_override is not None:
        clf_cat, clf_sub = classification_override
    elif row.get("classification_category"):
        clf_cat = str(row["classification_category"])
        clf_sub = str(row["classification_subcategory"]) if row.get("classification_subcategory") else None

    return CandidateIncidentContext(
        incident_id=str(row["id"]),
        authorized_scope_id=row_scope,
        normalized=norm,
        identity=identity,
        occurred_at=parse_utc(norm.occurred_at),
        resolved_at=parse_utc(str(row["resolved_at"])) if row.get("resolved_at") else None,
        raw_status=status_str or None,
        is_resolved=is_resolved,
        classification_category=clf_cat,
        classification_subcategory=clf_sub,
        title=norm.title,
        description=norm.description,
        error_codes=tuple(identity.error_codes),
        http_status_codes=tuple(identity.http_status_codes),
        alert_name=norm.alert_name,
    )


class CorrelationContextResolver:
    """Builds trusted CorrelationContext without reading supplemental client payloads."""

    def resolve(
        self,
        *,
        normalized_incident: NormalizedIncident,
        classification: ClassificationResult | None = None,
        assessment: SeverityPriorityAssessment | None = None,
        deduplication: DeduplicationResult | None = None,
        authorized_scope_id: str = "default",
        policy: CorrelationPolicy,
        assessed_at: datetime | None = None,
        dependency_edges: list[DependencyEdge] | tuple[DependencyEdge, ...] = (),
        topology_links: list[TopologyLink] | tuple[TopologyLink, ...] = (),
        change_events: list[ChangeEvent] | tuple[ChangeEvent, ...] = (),
        current_db_row: dict[str, Any] | None = None,
    ) -> CorrelationContext:
        now = (assessed_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
        identity = resolve_identity(
            normalized_incident,
            authorized_scope_id=authorized_scope_id,
            classification=classification,
            assessment=assessment,
        )
        confirmed_dups, uncertain_dups, canonical_id = _collect_dedup_sets(
            deduplication,
            current_incident_id=normalized_incident.incident_id,
        )
        # Never allow self in duplicate exclusion sets
        confirmed_dups = frozenset(i for i in confirmed_dups if i != normalized_incident.incident_id)
        uncertain_dups = frozenset(i for i in uncertain_dups if i != normalized_incident.incident_id)

        return CorrelationContext(
            current_incident=normalized_incident,
            current_identity=identity,
            current_occurred_at=parse_utc(normalized_incident.occurred_at),
            current_resolved_at=_extract_recovery_timestamp(normalized_incident, current_db_row),
            current_classification=classification,
            current_assessment=assessment,
            current_deduplication=deduplication,
            authorized_scope_id=authorized_scope_id,
            policy=policy,
            assessed_at=now,
            dependency_edges=tuple(e for e in dependency_edges if e.scope_id == authorized_scope_id),
            topology_links=tuple(l for l in topology_links if l.scope_id == authorized_scope_id),
            change_events=tuple(c for c in change_events if c.scope_id == authorized_scope_id),
            confirmed_duplicate_ids=confirmed_dups,
            uncertain_duplicate_ids=uncertain_dups,
            canonical_representative_id=canonical_id,
        )
