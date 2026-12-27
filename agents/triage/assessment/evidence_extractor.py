"""Evidence extraction reusing Step 1.3 temporal/negation/supplemental protections."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
from typing import Any

from agents.core.contracts import sanitize_payload
from agents.triage.assessment.enums import (
    AssessmentBasis,
    AssessmentSeverity,
    EvidenceTrustLevel,
    EvidenceType,
    ScopeLevel,
    map_reported_severity,
)
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import (
    AssessmentEvidenceItem,
    ContradictionDetail,
    ServiceMetadataInput,
)
from agents.triage.classification.feature_extractor import extract_features
from agents.triage.classification.schemas import ClassificationResult
from agents.triage.schemas import NormalizedIncident

# ---- Technical & Risk patterns (applied ONLY to active, non-negated/non-recovery text) ----
_OUTAGE_RE = re.compile(
    r"(?i)\b(?:service\s+(?:is\s+)?(?:unavailable|down|offline)|complete\s+outage|total\s+outage|"
    r"widespread\s+outage|full\s+outage|database\s+(?:is\s+)?(?:unavailable|down)|"
    r"site\s+down|all\s+requests?\s+failing|system\s+outage|major\s+outage)\b"
)
_DEGRADATION_RE = re.compile(
    r"(?i)\b(?:service\s+degradation|significant\s+degradation|degraded|partial\s+outage|"
    r"partial\s+degradation|elevated\s+error\s+rate|error\s+rate\s+(?:spike|increased|above|exceed)|"
    r"high\s+error\s+rate|502\s+bad\s+gateway|503\s+service\s+unavailable|504\s+gateway\s+timeout|"
    r"latency\s+(?:spike|increased|degradation)|high\s+(?:gc\s+pause\s+)?latency)\b"
)
_FAILED_HEALTH_RE = re.compile(
    r"(?i)\b(?:liveness\s+probe\s+failed|readiness\s+probe\s+failed|health\s+check(?:s)?\s+fail(?:ed|ing)|"
    r"failed\s+health\s+probe|crashloopbackoff|oomkilled)\b"
)
_INFO_ONLY_RE = re.compile(
    r"(?i)\b(?:informational(?:\s+event)?|no\s+(?:service\s+)?disruption|no\s+user\s+impact|"
    r"no\s+impact|routine\s+check|scheduled\s+notice|heartbeat\s+ok|fyi\s+notice)\b"
)
_DATA_LOSS_RE = re.compile(
    r"(?i)\b(?:confirmed\s+(?:major\s+)?data\s+loss|major\s+data\s+loss|data\s+corruption|"
    r"irreversible\s+data\s+loss|unrecoverable\s+data\s+loss|records?\s+permanently\s+deleted)\b"
)
_SECURITY_COMPROMISE_RE = re.compile(
    r"(?i)\b(?:confirmed\s+(?:active\s+)?(?:critical\s+)?(?:security\s+)?compromise|"
    r"active\s+(?:data\s+)?breach|ransomware\s+detected|exfiltrat(?:ed|ion)\s+confirmed|"
    r"unauthorized\s+admin\s+access\s+confirmed|remote\s+code\s+execution\s+exploited)\b"
)
_SECURITY_ALERT_RE = re.compile(
    r"(?i)\b(?:security\s+alert|suspicious\s+login|credential\s+stuffing|brute\s+force|"
    r"unauthorized\s+access|certificate\s+expir(?:ing|ed|ation)|ssl\s+certificate)\b"
)
_REDUNDANCY_LOSS_RE = re.compile(
    r"(?i)\b(?:loss\s+of\s+redundancy|single\s+point\s+of\s+failure|failover\s+unavailable|"
    r"no\s+healthy\s+replica|replica\s+offline|degraded\s+redundancy)\b"
)

# ---- Business impact patterns ----
_CUSTOMER_FACING_DISRUPTION_RE = re.compile(
    r"(?i)\b(?:customer[- ]facing\s+(?:service\s+)?(?:disruption|outage|impact|degradation)|"
    r"customers?\s+(?:cannot|unable\s+to|affected|impacted)|"
    r"users?\s+(?:cannot|unable\s+to|blocked\s+from)|confirmed\s+customer\s+impact|"
    r"widespread\s+(?:verified\s+)?customer\s+impact|checkout\s+unavailable|"
    r"payment(?:s)?\s+(?:failing|blocked|unavailable)|login\s+unavailable\s+for\s+users)\b"
)
_TRANSACTION_FAIL_RE = re.compile(
    r"(?i)\b(?:failed\s+business\s+transactions?|transactions?\s+failing|"
    r"order\s+processing\s+halted|critical\s+business\s+workflow\s+failure|"
    r"billing\s+pipeline\s+halted|revenue[- ]impacting\s+outage)\b"
)
_INTERNAL_DISRUPTION_RE = re.compile(
    r"(?i)\b(?:internal\s+operational\s+disruption|internal\s+tool(?:s)?\s+unavailable|"
    r"employee\s+workflow\s+impacted|ci/cd\s+blocked)\b"
)
_REGULATORY_RE = re.compile(
    r"(?i)\b(?:confirmed\s+(?:regulatory|compliance)\s+(?:impact|breach|violation)|"
    r"confirmed\s+financial\s+(?:loss|impact))\b"
)

# ---- Urgency / trend / workaround patterns ----
_DETERIORATING_RE = re.compile(
    r"(?i)\b(?:rapidly\s+(?:worsening|growing|increasing|deteriorating)|"
    r"steadily\s+(?:increasing|worsening|growing)|worsening|deteriorating|"
    r"error\s+rate\s+(?:climbing|rising|accelerating)|growth\s+rate\s+of|"
    r"filling\s+up\s+rapidly|trending\s+upward)\b"
)
_STABLE_RE = re.compile(
    r"(?i)\b(?:stable\s+(?:for|at)|not\s+worsening|steady\s+state|plateaued|"
    r"flat\s+trend|no\s+further\s+degradation)\b"
)
_WORKAROUND_YES_RE = re.compile(
    r"(?i)\b(?:verified\s+workaround\s+(?:available|in\s+place|active)|"
    r"workaround\s+(?:available|confirmed|in\s+place)|traffic\s+failover\s+active|"
    r"mitigated\s+by\s+workaround)\b"
)
_WORKAROUND_NO_RE = re.compile(
    r"(?i)\b(?:no\s+workaround(?:\s+available)?|without\s+(?:a\s+)?workaround|"
    r"workaround\s+unavailable)\b"
)
_IMMEDIATE_TIME_RE = re.compile(
    r"(?i)\b(?:immediate(?:ly)?\s+(?:operational\s+)?(?:consequences|action|risk)|"
    r"imminent\s+(?:exhaustion|outage|failure|data\s+loss)|hours?\s+until\s+exhaustion)\b"
)
_RECOVERY_STATE_RE = re.compile(
    r"(?i)\b(?:fully\s+recovered|incident\s+recovered|service\s+restored|"
    r"returned\s+to\s+normal|stabilized\s+at|converged\s+to\s+0|resolved)\b"
)

# ---- Explicit count extraction (never inferred from alert counts) ----
_COUNT_PATTERNS: dict[str, re.Pattern[str]] = {
    "affected_users": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+(?:users?|customers?)\b|\b(?:affected|impacted)[_\s]+(?:users?|customers?)\s*[:=]\s*([\d,]+)\b"),
    "affected_hosts": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+(?:hosts?|nodes?|servers?|instances?)\b|\b(?:affected|impacted)[_\s]+(?:hosts?|nodes?)\s*[:=]\s*([\d,]+)\b"),
    "affected_pods": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted|failing|crashing)\s+pods?\b|\b(?:affected|impacted)[_\s]+pods?\s*[:=]\s*([\d,]+)\b"),
    "affected_services": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+services?\b|\b(?:affected|impacted)[_\s]+services?\s*[:=]\s*([\d,]+)\b"),
    "affected_regions": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+regions?\b|\b(?:affected|impacted)[_\s]+regions?\s*[:=]\s*([\d,]+)\b"),
    "affected_environments": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+environments?\b|\b(?:affected|impacted)[_\s]+environments?\s*[:=]\s*([\d,]+)\b"),
    "affected_tenants": re.compile(r"(?i)\b([\d,]+)\s+(?:affected|impacted)\s+tenants?\b|\b(?:affected|impacted)[_\s]+tenants?\s*[:=]\s*([\d,]+)\b"),
}
_GLOBAL_SCOPE_RE = re.compile(r"(?i)\b(?:global\s+outage|all\s+regions?\s+(?:affected|impacted|down)|multi[- ]region\s+outage|100%\s+of\s+(?:users?|customers?|traffic))\b")
_WIDESPREAD_SCOPE_RE = re.compile(r"(?i)\b(?:widespread\s+(?:outage|impact|disruption|customer\s+impact)|multiple\s+services?\s+(?:affected|down)|majority\s+of\s+(?:users?|customers?)|entire\s+cluster)\b")
_ISOLATED_SCOPE_RE = re.compile(r"(?i)\b(?:single\s+(?:pod|host|node|instance|container)|isolated\s+(?:pod|host|node|failure|incident)|one\s+(?:pod|host|node))\b")
_ERROR_RATE_RE = re.compile(r"(?i)\berror\s+rate\s*(?:=|is|at|of|above|exceeds?|>|>=)?\s*(\d+(?:\.\d+)?)\s*%")
_AVAILABILITY_RE = re.compile(r"(?i)\bavailability\s*(?:=|is|at|of|dropped\s+to|<|<=)?\s*(\d{1,3}(?:\.\d+)?)\s*%")
_TIME_TO_EXHAUST_RE = re.compile(r"(?i)\b(?:time\s+to\s+exhaustion|exhaust(?:ed|ion)\s+in|full\s+in)\s*(?:=|is|:)?\s*(\d+(?:\.\d+)?)\s*(min|mins|minutes?|h|hr|hrs|hours?|d|day|days)\b")


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip().replace(" UTC", "Z").replace(" ", "T")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str):
        stripped = value.replace(",", "").strip()
        if stripped.isdigit():
            return int(stripped)
    return None


@dataclass
class ExtractedAssessmentEvidence:
    """Intermediate typed evidence bundle driving analyzers without mutating input."""

    evidence: list[AssessmentEvidenceItem] = field(default_factory=list)
    contradictions: list[ContradictionDetail] = field(default_factory=list)
    signals: dict[str, bool] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    scope_basis: str = "unknown"
    scope_hint: ScopeLevel | None = None
    error_rate_pct: float | None = None
    availability_pct: float | None = None
    max_resource_pct: float | None = None
    cert_expiry_days: float | None = None
    time_to_exhaustion_hours: float | None = None
    verified_workaround_available: bool | None = None
    deteriorating: bool | None = None
    reported_severity: AssessmentSeverity | None = None
    reported_severity_raw: str | None = None
    classification_category: str | None = None
    classification_subcategory: str | None = None
    is_recovered: bool = False
    is_resolved: bool = False
    has_active_disruption: bool = False
    is_stale_evidence: bool = False
    evidence_freshness_score: float = 1.0
    incident_opened_at: datetime | None = None
    acknowledged_at: datetime | None = None
    resolved_at: datetime | None = None
    contractual_response_sla_minutes: int | None = None
    contractual_resolution_sla_minutes: int | None = None
    warnings: list[str] = field(default_factory=list)

    def _next_id(self) -> str:
        return f"EV-{len(self.evidence) + 1:03d}"

    def add_evidence(
        self,
        *,
        source_field: str,
        observed_value: str,
        evidence_type: EvidenceType,
        trust_level: EvidenceTrustLevel,
        factor: str,
        contribution_score: float,
        rule_id: str,
        explanation: str,
        observed_at: str | None = None,
        dedup_keys: set[tuple[str, str]] | None = None,
    ) -> AssessmentEvidenceItem | None:
        if dedup_keys is not None:
            dk = (factor, rule_id)
            if dk in dedup_keys:
                return None
            dedup_keys.add(dk)
        safe_val = str(sanitize_payload(observed_value))[:300]
        safe_exp = str(sanitize_payload(explanation))[:400]
        item = AssessmentEvidenceItem(
            evidence_id=self._next_id(),
            source_field=source_field[:120],
            observed_value=safe_val or "observed",
            evidence_type=evidence_type,
            trust_level=trust_level,
            observed_at=observed_at,
            factor=factor,
            contribution_score=max(0.0, min(100.0, float(contribution_score))),
            rule_id=rule_id[:120],
            explanation=safe_exp,
        )
        self.evidence.append(item)
        return item


def _extract_structured_counts(
    incident: NormalizedIncident,
    active_text: str,
) -> tuple[dict[str, int], str]:
    """Extract ONLY explicit counts (never infer from alert count or hostnames)."""
    counts: dict[str, int] = {}
    basis = "unknown"

    # Authoritative labels/annotations first (NOT metadata.supplemental_payload)
    for src in (incident.labels, incident.annotations):
        for key in (
            "affected_users",
            "affected_hosts",
            "affected_pods",
            "affected_services",
            "affected_regions",
            "affected_environments",
            "affected_tenants",
        ):
            if key in src:
                parsed = _safe_int(src[key])
                if parsed is not None:
                    counts[key] = parsed
                    basis = "measured"

    # Text-reported explicit counts
    for key, pattern in _COUNT_PATTERNS.items():
        if key in counts:
            continue
        m = pattern.search(active_text)
        if m:
            raw_num = m.group(1) or m.group(2)
            parsed = _safe_int(raw_num)
            if parsed is not None:
                counts[key] = parsed
                if basis == "unknown":
                    basis = "reported"

    # Single host explicitly specified in normalized incident counts only as 1 host if isolated/unknown
    return counts, basis


def extract_assessment_evidence(
    incident: NormalizedIncident,
    *,
    classification: ClassificationResult | None,
    policy: AssessmentPolicy,
    basis: AssessmentBasis,
    assessed_at: datetime,
    service_metadata: ServiceMetadataInput | None = None,
) -> ExtractedAssessmentEvidence:
    """Extract deterministic, sanitized assessment evidence without mutating inputs."""
    bundle = ExtractedAssessmentEvidence()
    dedup: set[tuple[str, str]] = set()

    # Reuse Step 1.3 feature extractor for negation/remediation/recovery/hypothetical
    # filtering AND guaranteed isolation of metadata.supplemental_payload.
    features = extract_features(incident)

    bundle.incident_opened_at = _parse_iso_utc(incident.occurred_at)
    # Check only safe authoritative metadata keys (NEVER supplemental_payload)
    meta = incident.metadata or {}
    bundle.acknowledged_at = _parse_iso_utc(
        meta.get("acknowledged_at") if isinstance(meta.get("acknowledged_at"), str) else None
    )
    bundle.resolved_at = _parse_iso_utc(
        meta.get("resolved_at") if isinstance(meta.get("resolved_at"), str) else None
    )
    status_lower = (incident.status or "").strip().lower()
    bundle.is_resolved = status_lower in ("resolved", "closed", "rolled back")

    # Independent contractual SLA (only from explicit trusted metadata / inventory — NOT proposed priority)
    if service_metadata is not None:
        bundle.contractual_response_sla_minutes = service_metadata.contractual_response_sla_minutes
        bundle.contractual_resolution_sla_minutes = service_metadata.contractual_resolution_sla_minutes
    elif isinstance(meta.get("contractual_response_sla_minutes"), int):
        val = meta["contractual_response_sla_minutes"]
        if val >= 1:
            bundle.contractual_response_sla_minutes = val
    if bundle.contractual_resolution_sla_minutes is None and isinstance(
        meta.get("contractual_resolution_sla_minutes"), int
    ):
        val = meta["contractual_resolution_sla_minutes"]
        if val >= 1:
            bundle.contractual_resolution_sla_minutes = val

    # Reported severity (strictly contextual, never blindly copied)
    bundle.reported_severity_raw = incident.reported_severity
    bundle.reported_severity = map_reported_severity(incident.reported_severity)
    if bundle.reported_severity is not None:
        bundle.add_evidence(
            source_field="reported_severity",
            observed_value=str(incident.reported_severity),
            evidence_type=EvidenceType.SOURCE_REPORTED,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="context",
            contribution_score=0.0,
            rule_id="EV_REPORTED_SEVERITY",
            explanation="Source-reported severity retained as contextual evidence only.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if classification is not None and classification.classification_status == "CLASSIFIED":
        bundle.classification_category = classification.category.value
        bundle.classification_subcategory = classification.subcategory.value

    # Active text respects Step 1.3 filtering for CURRENT_STATE, while AT_INCIDENT_OPEN
    # can also read the original title/description when a recovery clause would otherwise
    # erase the opening impact (still avoiding metadata.supplemental_payload).
    active_parts = [
        features.title,
        features.description_active,
        *features.logs_active,
        features.labels_annotations_text,
    ]
    active_text = " . ".join(p for p in active_parts if p)

    # Full raw sanitized text for recovery / original-open checks only
    raw_narrative = " . ".join(
        str(sanitize_payload(x))
        for x in (incident.title, incident.description, *incident.logs[:20])
        if x
    )

    suppressed_reasons = {d.reason for d in features.suppressed_details}
    bundle.is_recovered = bool(
        bundle.is_resolved
        or ("recovery" in suppressed_reasons)
        or _RECOVERY_STATE_RE.search(raw_narrative)
    )

    # Choose analysis text based on explicit AssessmentBasis
    analysis_text = active_text
    if basis == AssessmentBasis.AT_INCIDENT_OPEN and bundle.is_recovered and not active_text.strip():
        analysis_text = " . ".join(
            p for p in (incident.title, incident.description) if p
        )
        # Keep warnings explicit
        bundle.warnings.append(
            "Assessed using AT_INCIDENT_OPEN narrative because incident has recovered."
        )

    # ---- Evidence freshness ----
    if bundle.incident_opened_at is not None:
        age_hours = max(0.0, (assessed_at - bundle.incident_opened_at).total_seconds() / 3600.0)
        if age_hours > policy.stale_evidence_after_hours and not bundle.is_resolved:
            bundle.is_stale_evidence = True
            bundle.evidence_freshness_score = 0.4
            bundle.warnings.append(
                f"Incident timestamp is {age_hours:.1f}h old (exceeds {policy.stale_evidence_after_hours:.0f}h freshness window)."
            )
        elif age_hours <= 4.0:
            bundle.evidence_freshness_score = 1.0
        else:
            bundle.evidence_freshness_score = 0.8
    else:
        bundle.evidence_freshness_score = 0.5

    # ---- Technical impact evidence ----
    m = _OUTAGE_RE.search(analysis_text)
    if m:
        bundle.signals["service_unavailable"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=90.0,
            rule_id="EV_SERVICE_UNAVAILABLE",
            explanation="Observed service unavailability or outage condition.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _DEGRADATION_RE.search(analysis_text)
    if m:
        bundle.signals["service_degradation"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=65.0,
            rule_id="EV_SERVICE_DEGRADATION",
            explanation="Observed service degradation, elevated errors, or latency impact.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _FAILED_HEALTH_RE.search(analysis_text)
    if m:
        bundle.signals["failed_health_probe"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=55.0,
            rule_id="EV_FAILED_HEALTH_PROBE",
            explanation="Container crash or health-check failure observed.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    # HTTP 5xx observations from Step 1.3 extractor
    http_5xx = sorted(c for c in features.http_status_codes if c.startswith("5"))
    if http_5xx:
        bundle.signals["http_5xx_observed"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="http_status",
            observed_value=f"HTTP {', '.join(http_5xx[:3])}",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=60.0,
            rule_id="EV_HTTP_5XX",
            explanation="HTTP 5xx server errors observed in active incident evidence.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    # Quantitative resource & telemetry metrics (from metrics + text quantities)
    max_pct: float | None = None
    for met in features.metrics:
        ml = met.name.lower()
        if met.unit == "%" and any(k in ml for k in ("cpu", "disk", "memory", "inode", "pool")):
            if max_pct is None or met.value > max_pct:
                max_pct = met.value
        elif met.unit == "%" and "error" in ml:
            bundle.error_rate_pct = max(bundle.error_rate_pct or 0.0, met.value)
        elif met.unit == "%" and "availability" in ml:
            bundle.availability_pct = met.value
        elif met.unit == "days" and ("cert" in ml or "expir" in ml):
            bundle.cert_expiry_days = met.value if bundle.cert_expiry_days is None else min(bundle.cert_expiry_days, met.value)

    for qty in features.text_quantities:
        if qty.kind in ("disk_usage_pct", "cpu_usage_pct", "memory_usage_pct"):
            if max_pct is None or qty.value > max_pct:
                max_pct = qty.value
        elif qty.kind == "cert_expiry_days":
            bundle.cert_expiry_days = (
                qty.value
                if bundle.cert_expiry_days is None
                else min(bundle.cert_expiry_days, qty.value)
            )
        elif qty.kind == "packet_loss_pct" and qty.value >= 1.0:
            bundle.signals["network_degradation"] = True
            bundle.add_evidence(
                source_field=qty.source_field,
                observed_value=qty.raw_match,
                evidence_type=EvidenceType.DIRECT_OBSERVATION,
                trust_level=EvidenceTrustLevel.HIGH,
                factor="technical_impact",
                contribution_score=60.0 if qty.value >= 5.0 else 40.0,
                rule_id="EV_PACKET_LOSS",
                explanation="Elevated packet loss observed.",
                observed_at=incident.occurred_at,
                dedup_keys=dedup,
            )

    em = _ERROR_RATE_RE.search(analysis_text)
    if em:
        try:
            err_val = float(em.group(1))
            bundle.error_rate_pct = max(bundle.error_rate_pct or 0.0, err_val)
        except ValueError:
            pass

    am = _AVAILABILITY_RE.search(analysis_text)
    if am and bundle.availability_pct is None:
        try:
            bundle.availability_pct = float(am.group(1))
        except ValueError:
            pass

    bundle.max_resource_pct = max_pct
    if max_pct is not None and max_pct >= 80.0:
        bundle.signals["resource_saturation"] = True
        bundle.add_evidence(
            source_field="metrics",
            observed_value=f"resource_utilization={max_pct:.1f}%",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="operational_risk",
            contribution_score=75.0 if max_pct >= 95.0 else 55.0,
            rule_id="EV_RESOURCE_SATURATION",
            explanation="High resource utilization detected (does not by itself prove outage).",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if bundle.error_rate_pct is not None and bundle.error_rate_pct > 0:
        bundle.signals["error_rate_elevated"] = bundle.error_rate_pct >= 1.0
        bundle.add_evidence(
            source_field="metrics",
            observed_value=f"error_rate={bundle.error_rate_pct:.2f}%",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=80.0 if bundle.error_rate_pct >= 25.0 else (60.0 if bundle.error_rate_pct >= 5.0 else 35.0),
            rule_id="EV_ERROR_RATE",
            explanation="Measured error rate reported in incident telemetry.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if bundle.availability_pct is not None:
        bundle.add_evidence(
            source_field="metrics",
            observed_value=f"availability={bundle.availability_pct:.2f}%",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=95.0 if bundle.availability_pct < 50.0 else (75.0 if bundle.availability_pct < 95.0 else (40.0 if bundle.availability_pct < 99.5 else 10.0)),
            rule_id="EV_AVAILABILITY",
            explanation="Measured service availability observed.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    # Data loss & security compromise (critical safety triggers — require explicit phrasing)
    m = _DATA_LOSS_RE.search(analysis_text)
    if m:
        bundle.signals["confirmed_major_data_loss"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=95.0,
            rule_id="EV_MAJOR_DATA_LOSS",
            explanation="Confirmed major data loss or irreversible corruption reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _SECURITY_COMPROMISE_RE.search(analysis_text)
    if m:
        bundle.signals["confirmed_security_compromise"] = True
        bundle.has_active_disruption = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="technical_impact",
            contribution_score=95.0,
            rule_id="EV_SECURITY_COMPROMISE",
            explanation="Confirmed active critical security compromise reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _SECURITY_ALERT_RE.search(analysis_text)
    if m and not bundle.signals.get("confirmed_security_compromise"):
        bundle.signals["security_alert"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DERIVED_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="operational_risk",
            contribution_score=45.0,
            rule_id="EV_SECURITY_ALERT",
            explanation="Security alert or certificate notice observed (not treated as confirmed compromise).",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _REDUNDANCY_LOSS_RE.search(analysis_text)
    if m:
        bundle.signals["redundancy_loss"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="operational_risk",
            contribution_score=70.0,
            rule_id="EV_REDUNDANCY_LOSS",
            explanation="Loss of redundancy or failover capability observed.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if bundle.cert_expiry_days is not None:
        bundle.signals["cert_expiring"] = True
        score = 80.0 if bundle.cert_expiry_days <= 3 else (60.0 if bundle.cert_expiry_days <= 7 else (35.0 if bundle.cert_expiry_days <= 30 else 10.0))
        bundle.add_evidence(
            source_field="narrative",
            observed_value=f"certificate_expiry_days={bundle.cert_expiry_days:.0f}",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="operational_risk",
            contribution_score=score,
            rule_id="EV_CERT_EXPIRY",
            explanation="Remaining TLS/SSL certificate validity measured in days.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if (
        (_INFO_ONLY_RE.search(analysis_text) or _INFO_ONLY_RE.search(raw_narrative))
        and not bundle.has_active_disruption
    ):
        bundle.signals["informational_only"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value="informational event / no disruption",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="technical_impact",
            contribution_score=5.0,
            rule_id="EV_INFO_ONLY",
            explanation="Affirmative evidence indicates an informational event with no demonstrated disruption.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    # ---- Business impact evidence (NEVER invent revenue/customer loss) ----
    m = _CUSTOMER_FACING_DISRUPTION_RE.search(analysis_text)
    if m:
        bundle.signals["customer_facing_disruption"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="business_impact",
            contribution_score=85.0 if "widespread" in m.group(0).lower() else 70.0,
            rule_id="EV_CUSTOMER_IMPACT",
            explanation="Explicit customer-facing disruption reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _TRANSACTION_FAIL_RE.search(analysis_text)
    if m:
        bundle.signals["failed_business_transactions"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="business_impact",
            contribution_score=85.0,
            rule_id="EV_TRANSACTION_FAILURE",
            explanation="Explicit business transaction or workflow failure reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _REGULATORY_RE.search(analysis_text)
    if m:
        bundle.signals["regulatory_or_financial_impact"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.HIGH,
            factor="business_impact",
            contribution_score=90.0,
            rule_id="EV_REGULATORY_IMPACT",
            explanation="Confirmed regulatory, compliance, or financial impact reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    m = _INTERNAL_DISRUPTION_RE.search(analysis_text)
    if m:
        bundle.signals["internal_disruption"] = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value=m.group(0),
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="business_impact",
            contribution_score=40.0,
            rule_id="EV_INTERNAL_DISRUPTION",
            explanation="Internal operational disruption reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    # ---- Explicit affected scope counts & descriptors ----
    counts, scope_basis = _extract_structured_counts(incident, analysis_text)
    if not counts and _INFO_ONLY_RE.search(raw_narrative) and not bundle.has_active_disruption:
        counts, scope_basis = _extract_structured_counts(incident, raw_narrative)
    bundle.counts = counts
    bundle.scope_basis = scope_basis
    if counts:
        bundle.add_evidence(
            source_field="scope_counts",
            observed_value=", ".join(f"{k}={v}" for k, v in sorted(counts.items())),
            evidence_type=(
                EvidenceType.DIRECT_OBSERVATION
                if scope_basis == "measured"
                else EvidenceType.SOURCE_REPORTED
            ),
            trust_level=(
                EvidenceTrustLevel.HIGH
                if scope_basis == "measured"
                else EvidenceTrustLevel.MEDIUM
            ),
            factor="affected_scope",
            contribution_score=0.0,  # Computed in ImpactAnalyzer from counts
            rule_id="EV_SCOPE_COUNT",
            explanation=f"Explicit affected scope counts ({scope_basis}).",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if _GLOBAL_SCOPE_RE.search(analysis_text):
        bundle.scope_hint = ScopeLevel.GLOBAL
        bundle.signals["widespread_scope"] = True
    elif _WIDESPREAD_SCOPE_RE.search(analysis_text):
        bundle.scope_hint = ScopeLevel.WIDESPREAD
        bundle.signals["widespread_scope"] = True
    elif _ISOLATED_SCOPE_RE.search(analysis_text):
        bundle.scope_hint = ScopeLevel.ISOLATED

    # ---- Urgency signals ----
    if _DETERIORATING_RE.search(analysis_text):
        bundle.deteriorating = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value="explicit deterioration / worsening trend",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="urgency",
            contribution_score=80.0,
            rule_id="EV_DETERIORATING",
            explanation="Explicit worsening trend or deterioration reported.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )
    elif _STABLE_RE.search(analysis_text):
        bundle.deteriorating = False

    if _WORKAROUND_YES_RE.search(analysis_text):
        bundle.verified_workaround_available = True
        bundle.add_evidence(
            source_field="narrative",
            observed_value="verified workaround available",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="urgency",
            contribution_score=20.0,
            rule_id="EV_WORKAROUND_YES",
            explanation="Verified workaround reduces immediate urgency.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )
    elif _WORKAROUND_NO_RE.search(analysis_text):
        bundle.verified_workaround_available = False
        bundle.add_evidence(
            source_field="narrative",
            observed_value="no workaround available",
            evidence_type=EvidenceType.DIRECT_OBSERVATION,
            trust_level=EvidenceTrustLevel.MEDIUM,
            factor="urgency",
            contribution_score=85.0,
            rule_id="EV_WORKAROUND_NO",
            explanation="Absence of workaround increases urgency.",
            observed_at=incident.occurred_at,
            dedup_keys=dedup,
        )

    if _IMMEDIATE_TIME_RE.search(analysis_text):
        bundle.signals["immediate_time_sensitivity"] = True

    tm = _TIME_TO_EXHAUST_RE.search(analysis_text)
    if tm:
        try:
            qty_val = float(tm.group(1))
            unit = tm.group(2).lower()
            if unit.startswith("min"):
                bundle.time_to_exhaustion_hours = qty_val / 60.0
            elif unit.startswith("h"):
                bundle.time_to_exhaustion_hours = qty_val
            else:
                bundle.time_to_exhaustion_hours = qty_val * 24.0
        except ValueError:
            pass

    # ---- Contradiction detection ----
    if bundle.signals.get("service_unavailable") and bundle.signals.get("informational_only"):
        ev_ids = [
            e.evidence_id
            for e in bundle.evidence
            if e.rule_id in ("EV_SERVICE_UNAVAILABLE", "EV_INFO_ONLY")
        ]
        bundle.contradictions.append(
            ContradictionDetail(
                factor="technical_impact",
                description="Active outage evidence conflicts with informational/no-impact statements.",
                evidence_ids=ev_ids,
            )
        )
    if bundle.verified_workaround_available is True and _WORKAROUND_NO_RE.search(analysis_text):
        bundle.contradictions.append(
            ContradictionDetail(
                factor="urgency",
                description="Conflicting statements regarding workaround availability.",
            )
        )
    if bundle.signals.get("service_unavailable") and bundle.is_recovered and basis == AssessmentBasis.CURRENT_STATE:
        bundle.contradictions.append(
            ContradictionDetail(
                factor="temporal_state",
                description="Active outage phrase co-occurs with recovery indicator under CURRENT_STATE basis.",
            )
        )

    return bundle
