"""Deterministic normalization utilities for Agent 01 (Step 1.2)."""

from datetime import datetime, timezone
import re
from typing import Any

from agents.core.contracts import sanitize_payload
from agents.core.exceptions import AgentInputValidationError
from agents.triage.schemas import (
    CanonicalIncidentSource,
    NormalizedIncident,
    ReportedSeverity,
)


MAX_NESTING_DEPTH = 8
_INLINE_WS_RE = re.compile(r"\s+")

_SOURCE_ALIASES: dict[str, CanonicalIncidentSource] = {
    "database": "database",
    "db": "database",
    "system": "database",
    "manual": "manual",
    "api": "manual",
    "test": "manual",
    "alertmanager": "alertmanager",
    "prometheus": "alertmanager",
    "prometheus_alertmanager": "alertmanager",
    "webhook": "webhook",
    "generic_webhook": "webhook",
    "simulation": "simulation",
    "simulator": "simulation",
    "simulated": "simulation",
}

_SEVERITY_MAP: dict[str, ReportedSeverity] = {
    "critical": "Critical",
    "crit": "Critical",
    "sev1": "Critical",
    "sev-1": "Critical",
    "p0": "Critical",
    "p1": "Critical",
    "emergency": "Critical",
    "fatal": "Critical",
    "high": "High",
    "major": "High",
    "error": "High",
    "err": "High",
    "sev2": "High",
    "sev-2": "High",
    "p2": "High",
    "page": "High",
    "medium": "Medium",
    "med": "Medium",
    "warning": "Medium",
    "warn": "Medium",
    "moderate": "Medium",
    "sev3": "Medium",
    "sev-3": "Medium",
    "p3": "Medium",
    "low": "Low",
    "minor": "Low",
    "info": "Low",
    "informational": "Low",
    "sev4": "Low",
    "sev-4": "Low",
    "p4": "Low",
}

_OPTIONAL_COMPLETENESS_FIELDS: tuple[str, ...] = (
    "source_event_id",
    "service",
    "host",
    "environment",
    "alert_name",
    "reported_severity",
    "status",
    "occurred_at",
)

_DB_TIMESTAMP_FORMATS: tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S UTC",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
)


def utc_now_iso() -> str:
    """Return current UTC time formatted as strict ISO 8601 ending in 'Z'."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_nesting_depth(value: Any, *, max_depth: int = MAX_NESTING_DEPTH, _depth: int = 0) -> None:
    """Reject deeply nested untrusted payloads before normalization."""
    if _depth > max_depth:
        raise AgentInputValidationError(
            f"Payload exceeds maximum allowed nesting depth of {max_depth}."
        )
    if isinstance(value, dict):
        for item in value.values():
            validate_nesting_depth(item, max_depth=max_depth, _depth=_depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            validate_nesting_depth(item, max_depth=max_depth, _depth=_depth + 1)


def normalize_inline_text(value: Any, *, max_len: int | None = None) -> str | None:
    """Trim and collapse whitespace on single-line text while preserving Unicode."""
    if value is None:
        return None
    text = str(value).replace("\x00", "")
    cleaned = _INLINE_WS_RE.sub(" ", text).strip()
    if not cleaned:
        return None
    if max_len is not None and len(cleaned) > max_len:
        return cleaned[:max_len].rstrip()
    return cleaned


def normalize_multiline_text(value: Any, *, max_len: int | None = None) -> str:
    """Normalize line endings and trim edges on untrusted multi-line text (Unicode safe)."""
    if value is None:
        return ""
    text = str(value).replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.strip() for line in text.split("\n")]
    cleaned = "\n".join(lines).strip()
    if max_len is not None and len(cleaned) > max_len:
        return cleaned[:max_len].rstrip()
    return cleaned


def normalize_source(source: Any) -> CanonicalIncidentSource:
    """Normalize a source identifier to one of the five canonical sources."""
    if not isinstance(source, str):
        raise AgentInputValidationError("Incident source must be a string.")
    key = source.strip().lower().replace("-", "_").replace(" ", "_")
    canonical = _SOURCE_ALIASES.get(key)
    if canonical is None:
        raise AgentInputValidationError(f"Unsupported incident source '{source.strip()}'.")
    return canonical


def normalize_timestamp_utc(
    value: Any,
    *,
    field_name: str = "occurred_at",
    warnings: list[str] | None = None,
) -> str | None:
    """Convert supported timestamp representations to UTC ISO 8601 ('...Z').

    Returns None and records a warning if the timestamp is invalid instead of
    inventing a value.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            if warnings is not None:
                warnings.append(f"Naive timestamp in '{field_name}' assumed to be UTC.")
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        # Try explicit known formats first, then ISO 8601 parser.
        for fmt in _DB_TIMESTAMP_FORMATS:
            try:
                dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                return dt.isoformat().replace("+00:00", "Z")
            except ValueError:
                continue
        try:
            iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is None:
                if warnings is not None:
                    warnings.append(f"Naive timestamp in '{field_name}' assumed to be UTC.")
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            if warnings is not None:
                warnings.append(f"Unparseable timestamp in '{field_name}' was preserved as null.")
            return None

    if warnings is not None:
        warnings.append(f"Unsupported timestamp type in '{field_name}' was preserved as null.")
    return None


def normalize_reported_severity(
    value: Any,
    *,
    warnings: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> ReportedSeverity | None:
    """Map an explicitly reported severity value without predicting severity."""
    if value is None:
        return None
    cleaned = normalize_inline_text(value)
    if not cleaned:
        return None
    mapped = _SEVERITY_MAP.get(cleaned.lower())
    if mapped is not None:
        return mapped
    if metadata is not None:
        metadata["raw_reported_severity"] = cleaned
    if warnings is not None:
        warnings.append(
            f"Unrecognized reported severity '{cleaned[:64]}' preserved without mapping."
        )
    return None


def sort_mapping_deterministically(mapping: dict[str, Any]) -> dict[str, Any]:
    """Recursively sort dict keys for deterministic output comparison."""
    result: dict[str, Any] = {}
    for key in sorted(mapping.keys(), key=lambda k: str(k)):
        val = mapping[key]
        if isinstance(val, dict):
            result[str(key)] = sort_mapping_deterministically(val)
        elif isinstance(val, list):
            result[str(key)] = [
                sort_mapping_deterministically(item) if isinstance(item, dict) else item
                for item in val
            ]
        else:
            result[str(key)] = val
    return result


def normalize_string_dict(raw: Any) -> dict[str, Any]:
    """Normalize labels/annotations/metadata into a sanitized, deterministically sorted dict."""
    if not isinstance(raw, dict):
        return {}
    sanitized = sanitize_payload(raw)
    cleaned: dict[str, Any] = {}
    for key, value in sanitized.items():
        k = normalize_inline_text(key, max_len=128)
        if not k:
            continue
        if isinstance(value, str):
            cleaned[k] = normalize_multiline_text(value, max_len=4000)
        else:
            cleaned[k] = value
    return sort_mapping_deterministically(cleaned)


def normalize_logs(raw: Any, *, max_entries: int = 100) -> list[str]:
    """Normalize log entries from strings or AegisOps log dicts into redacted strings."""
    if raw is None:
        return []
    entries = raw if isinstance(raw, list) else [raw]
    normalized: list[str] = []
    for entry in entries[:max_entries]:
        if isinstance(entry, dict):
            sanitized_entry = sanitize_payload(entry)
            text = (
                sanitized_entry.get("line")
                or sanitized_entry.get("message")
                or sanitized_entry.get("msg")
                or str(sanitized_entry)
            )
        else:
            text = sanitize_payload(str(entry))
        cleaned = normalize_inline_text(text, max_len=2000)
        if cleaned:
            normalized.append(cleaned)
    return normalized


def normalize_metrics(raw: Any, *, max_entries: int = 100) -> list[dict[str, Any]]:
    """Normalize metrics from either a list of dicts or a flat key/value mapping."""
    if raw is None:
        return []
    if isinstance(raw, dict):
        sanitized = sanitize_payload(raw)
        items = [
            {"name": normalize_inline_text(k, max_len=128) or str(k), "value": v}
            for k, v in sorted(sanitized.items(), key=lambda kv: str(kv[0]))
        ]
        return items[:max_entries]
    if isinstance(raw, list):
        items = []
        for entry in raw[:max_entries]:
            if isinstance(entry, dict):
                items.append(sort_mapping_deterministically(sanitize_payload(entry)))
            else:
                items.append({"value": sanitize_payload(entry)})
        return items
    return []


def compute_missing_fields(data: dict[str, Any]) -> list[str]:
    """Return a sorted deterministic list of absent optional fields."""
    missing: list[str] = []
    for field_name in _OPTIONAL_COMPLETENESS_FIELDS:
        val = data.get(field_name)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field_name)
    return sorted(missing)


def deduplicate_warnings(warnings: list[str]) -> list[str]:
    """Preserve warning order while removing exact duplicates."""
    seen: set[str] = set()
    result: list[str] = []
    for item in warnings:
        cleaned = normalize_inline_text(item, max_len=500)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def finalize_normalized_incident(
    *,
    incident_id: str,
    source: CanonicalIncidentSource,
    title: str,
    description: str,
    received_at: str | None = None,
    source_event_id: str | None = None,
    service: str | None = None,
    host: str | None = None,
    environment: str | None = None,
    alert_name: str | None = None,
    reported_severity: ReportedSeverity | None = None,
    status: str | None = None,
    occurred_at: str | None = None,
    labels: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
    metrics: list[dict[str, Any]] | None = None,
    logs: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> NormalizedIncident:
    """Assemble, sanitize, sort, and validate a NormalizedIncident instance."""
    clean_title = normalize_inline_text(sanitize_payload(title), max_len=500)
    if not clean_title:
        raise AgentInputValidationError("Normalized incident title must not be empty.")
    clean_description = normalize_multiline_text(sanitize_payload(description), max_len=16000)

    clean_labels = normalize_string_dict(labels or {})
    clean_annotations = normalize_string_dict(annotations or {})
    clean_metadata = normalize_string_dict(metadata or {})
    clean_metrics = normalize_metrics(metrics or [])
    clean_logs = normalize_logs(logs or [])
    clean_warnings = deduplicate_warnings(list(warnings or []))

    payload_dict: dict[str, Any] = {
        "schema_version": "1.0",
        "incident_id": incident_id.strip(),
        "source": source,
        "source_event_id": normalize_inline_text(source_event_id, max_len=200),
        "title": clean_title,
        "description": clean_description,
        "service": normalize_inline_text(service, max_len=128),
        "host": normalize_inline_text(host, max_len=255),
        "environment": normalize_inline_text(environment, max_len=64),
        "alert_name": normalize_inline_text(alert_name, max_len=200),
        "reported_severity": reported_severity,
        "status": normalize_inline_text(status, max_len=64),
        "occurred_at": occurred_at,
        "received_at": received_at or utc_now_iso(),
        "labels": clean_labels,
        "annotations": clean_annotations,
        "metrics": clean_metrics,
        "logs": clean_logs,
        "metadata": clean_metadata,
        "normalization_warnings": clean_warnings,
    }
    payload_dict["missing_fields"] = compute_missing_fields(payload_dict)
    return NormalizedIncident.model_validate(payload_dict)


def merge_with_authoritative_incident(
    normalized: NormalizedIncident,
    db_incident: dict[str, Any],
) -> NormalizedIncident:
    """Enforce trusted database fields so request payloads cannot overwrite them."""
    warnings = list(normalized.normalization_warnings)
    metadata = dict(normalized.metadata)
    protected: list[str] = ["incident_id", "status"]
    supplemental: dict[str, Any] = {}

    db_id = str(db_incident["id"])
    db_status = normalize_inline_text(db_incident.get("status"), max_len=64)
    db_service = normalize_inline_text(db_incident.get("service"), max_len=128)
    db_title = normalize_inline_text(db_incident.get("title"), max_len=500)
    db_description = normalize_multiline_text(
        db_incident.get("summary_text") or "", max_len=16000
    )
    db_severity = normalize_reported_severity(db_incident.get("severity"))
    db_opened_at = normalize_timestamp_utc(
        db_incident.get("opened_at"), field_name="db.opened_at", warnings=warnings
    )

    if normalized.incident_id != db_id:
        warnings.append(
            "Trusted database field 'incident_id' was preserved and not overwritten by request payload."
        )

    if normalized.status and db_status and normalized.status != db_status:
        warnings.append(
            "Trusted database field 'status' was preserved and not overwritten by request payload."
        )

    effective_status = db_status or normalized.status
    effective_title = normalized.title
    effective_description = normalized.description
    effective_service = normalized.service
    effective_severity = normalized.reported_severity
    effective_occurred_at = normalized.occurred_at

    # Always protect core persisted database fields across all sources when DB has them.
    if db_title:
        protected.append("title")
        if normalized.title and normalized.title != db_title:
            if normalized.source != "database":
                supplemental["title"] = sanitize_payload(normalized.title)
                warnings.append(
                    "Trusted database field 'title' was preserved over conflicting request payload value."
                )
        effective_title = db_title

    if db_description:
        protected.append("description")
        if normalized.description and normalized.description != db_description:
            if normalized.source != "database":
                supplemental["description"] = sanitize_payload(normalized.description)
                warnings.append(
                    "Trusted database field 'description' was preserved over conflicting request payload value."
                )
        effective_description = db_description

    if db_service:
        protected.append("service")
        if normalized.service and normalized.service != db_service:
            if normalized.source != "database":
                supplemental["service"] = sanitize_payload(normalized.service)
                warnings.append(
                    "Trusted database field 'service' was preserved over conflicting request payload value."
                )
        effective_service = db_service

    if db_severity is not None:
        protected.append("reported_severity")
        if normalized.reported_severity and normalized.reported_severity != db_severity:
            if normalized.source != "database":
                supplemental["reported_severity"] = normalized.reported_severity
                warnings.append(
                    "Trusted database field 'reported_severity' was preserved over conflicting request payload value."
                )
        effective_severity = db_severity

    if normalized.source == "database":
        if db_opened_at is not None:
            effective_occurred_at = db_opened_at
            protected.append("occurred_at")
    else:
        if effective_occurred_at is None and db_opened_at is not None:
            effective_occurred_at = db_opened_at
        if db_opened_at is not None:
            metadata["db_opened_at"] = db_opened_at

    if supplemental:
        metadata["supplemental_payload"] = sort_mapping_deterministically(supplemental)
    metadata["authoritative_db_fields"] = sorted(set(protected))
    metadata["incident_record_loaded"] = True
    if db_incident.get("execution_mode"):
        metadata["execution_mode"] = str(db_incident["execution_mode"])
    if db_incident.get("alert_fingerprint") and not normalized.source_event_id:
        source_event_id = str(db_incident["alert_fingerprint"])
    else:
        source_event_id = normalized.source_event_id

    updated_dict = normalized.model_dump()
    updated_dict.update(
        {
            "incident_id": db_id,
            "source_event_id": source_event_id,
            "title": effective_title,
            "description": effective_description,
            "service": effective_service,
            "reported_severity": effective_severity,
            "status": effective_status,
            "occurred_at": effective_occurred_at,
            "metadata": sort_mapping_deterministically(metadata),
            "normalization_warnings": deduplicate_warnings(warnings),
        }
    )
    updated_dict["missing_fields"] = compute_missing_fields(updated_dict)
    return NormalizedIncident.model_validate(updated_dict)
