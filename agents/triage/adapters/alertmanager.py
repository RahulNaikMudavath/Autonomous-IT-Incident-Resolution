"""Prometheus / Alertmanager payload adapter preserving all alerts."""

from typing import Any

from agents.core.exceptions import AgentInputValidationError
from agents.triage.adapters.base import IncidentSourceAdapter
from agents.triage.normalizer import (
    finalize_normalized_incident,
    normalize_inline_text,
    normalize_multiline_text,
    normalize_reported_severity,
    normalize_string_dict,
    normalize_timestamp_utc,
)
from agents.triage.schemas import CanonicalIncidentSource, NormalizedIncident


class AlertmanagerIncidentAdapter(IncidentSourceAdapter):
    """Adapts Prometheus/Alertmanager webhook payloads with multi-alert fidelity."""

    @property
    def source_name(self) -> CanonicalIncidentSource:
        return "alertmanager"

    def normalize(
        self,
        *,
        incident_id: str,
        payload: dict[str, Any],
        db_incident: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        received_at: str | None = None,
    ) -> NormalizedIncident:
        del db_incident
        if not isinstance(payload, dict):
            raise AgentInputValidationError("Alertmanager payload must be a JSON object.")

        alerts = payload.get("alerts")
        if not isinstance(alerts, list) or not alerts:
            raise AgentInputValidationError(
                "Alertmanager payload must include a non-empty 'alerts' list."
            )

        warnings: list[str] = []
        meta: dict[str, Any] = dict(metadata or {})
        merged_labels: dict[str, Any] = normalize_string_dict(payload.get("commonLabels") or {})
        merged_annotations: dict[str, Any] = normalize_string_dict(
            payload.get("commonAnnotations") or {}
        )

        normalized_alerts: list[dict[str, Any]] = []
        starts_candidates: list[str] = []
        label_conflicts: set[str] = set()
        annotation_conflicts: set[str] = set()

        for idx, raw_alert in enumerate(alerts):
            if not isinstance(raw_alert, dict):
                raise AgentInputValidationError(
                    f"Alertmanager alert entry at index {idx} must be an object."
                )
            labels = normalize_string_dict(raw_alert.get("labels") or {})
            annotations = normalize_string_dict(raw_alert.get("annotations") or {})

            for k, v in labels.items():
                if k in merged_labels and merged_labels[k] != v:
                    label_conflicts.add(k)
                else:
                    merged_labels.setdefault(k, v)

            for k, v in annotations.items():
                if k in merged_annotations and merged_annotations[k] != v:
                    annotation_conflicts.add(k)
                else:
                    merged_annotations.setdefault(k, v)

            starts_at = normalize_timestamp_utc(
                raw_alert.get("startsAt"),
                field_name=f"alerts[{idx}].startsAt",
                warnings=warnings,
            )
            ends_at = normalize_timestamp_utc(
                raw_alert.get("endsAt"),
                field_name=f"alerts[{idx}].endsAt",
                warnings=warnings,
            )
            if starts_at:
                starts_candidates.append(starts_at)

            alert_severity = normalize_reported_severity(
                labels.get("severity"),
                warnings=warnings,
            )
            alert_name = normalize_inline_text(labels.get("alertname"))
            service = normalize_inline_text(
                labels.get("service") or labels.get("job") or labels.get("application")
            )
            host = normalize_inline_text(
                labels.get("host") or labels.get("hostname") or labels.get("instance")
            )
            environment = normalize_inline_text(
                labels.get("environment") or labels.get("env")
            )
            fingerprint = normalize_inline_text(raw_alert.get("fingerprint"))
            alert_status = normalize_inline_text(raw_alert.get("status") or payload.get("status"))

            normalized_alerts.append(
                {
                    "alert_name": alert_name,
                    "annotations": annotations,
                    "ends_at": ends_at,
                    "environment": environment,
                    "fingerprint": fingerprint,
                    "host": host,
                    "labels": labels,
                    "reported_severity": alert_severity,
                    "service": service,
                    "starts_at": starts_at,
                    "status": alert_status,
                }
            )

        if label_conflicts:
            warnings.append(
                f"Conflicting label values across multiple Alertmanager alerts: {', '.join(sorted(label_conflicts))}."
            )
        if annotation_conflicts:
            warnings.append(
                f"Conflicting annotation values across multiple Alertmanager alerts: {', '.join(sorted(annotation_conflicts))}."
            )
        if len(normalized_alerts) > 1:
            warnings.append(
                f"Payload contained {len(normalized_alerts)} Alertmanager alerts; all alerts were preserved in metadata.alerts."
            )

        primary = normalized_alerts[0]
        service = primary["service"] or normalize_inline_text(
            merged_labels.get("service") or merged_labels.get("job")
        )
        host = primary["host"] or normalize_inline_text(
            merged_labels.get("host") or merged_labels.get("instance")
        )
        environment = primary["environment"] or normalize_inline_text(
            merged_labels.get("environment") or merged_labels.get("env")
        )
        alert_name = primary["alert_name"] or normalize_inline_text(
            merged_labels.get("alertname")
        )

        primary_summary = (
            primary["annotations"].get("summary")
            or merged_annotations.get("summary")
            or (f"{alert_name} on {service}" if alert_name and service else alert_name)
            or f"Alertmanager alert ({len(normalized_alerts)})"
        )
        title = normalize_inline_text(primary_summary, max_len=450) or "Alertmanager alert"
        if len(normalized_alerts) > 1:
            title = f"{title} (+{len(normalized_alerts) - 1} more alert{'s' if len(normalized_alerts) > 2 else ''})"

        descriptions: list[str] = []
        for idx, alert in enumerate(normalized_alerts, start=1):
            desc = (
                alert["annotations"].get("description")
                or alert["annotations"].get("summary")
                or alert["alert_name"]
                or f"Alert {idx}"
            )
            if len(normalized_alerts) > 1:
                prefix = f"[{idx}] "
            else:
                prefix = ""
            descriptions.append(f"{prefix}{normalize_multiline_text(desc, max_len=2000)}")

        occurred_at = min(starts_candidates) if starts_candidates else None
        source_event_id = (
            primary["fingerprint"]
            or normalize_inline_text(payload.get("groupKey"))
        )
        reported_severity = primary["reported_severity"]
        if reported_severity is None and merged_labels.get("severity"):
            reported_severity = normalize_reported_severity(
                merged_labels.get("severity"),
                warnings=warnings,
                metadata=meta,
            )

        meta["alert_count"] = len(normalized_alerts)
        meta["alerts"] = normalized_alerts
        if payload.get("receiver"):
            meta["receiver"] = normalize_inline_text(payload.get("receiver"))
        if payload.get("groupKey"):
            meta["group_key"] = normalize_inline_text(payload.get("groupKey"))
        if payload.get("externalURL"):
            meta["external_url"] = normalize_inline_text(payload.get("externalURL"), max_len=500)

        return finalize_normalized_incident(
            incident_id=incident_id,
            source="alertmanager",
            source_event_id=source_event_id,
            title=title,
            description="\n".join(descriptions),
            service=service,
            host=host,
            environment=environment,
            alert_name=alert_name,
            reported_severity=reported_severity,
            status=normalize_inline_text(payload.get("status") or primary["status"]),
            occurred_at=occurred_at,
            received_at=received_at,
            labels=merged_labels,
            annotations=merged_annotations,
            metrics=[],
            logs=[],
            metadata=meta,
            warnings=warnings,
        )
