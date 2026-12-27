"""Reusable, Unicode-safe, negation/temporal/quantitative feature extractor (Step 1.3.2)."""

from dataclasses import dataclass, field
import re
from typing import Any

from agents.core.contracts import sanitize_payload
from agents.triage.schemas import NormalizedIncident


MAX_TITLE_CHARS = 500
MAX_DESCRIPTION_CHARS = 8000
MAX_LOG_LINES = 50
MAX_LOG_LINE_CHARS = 2000

_WS_RE = re.compile(r"\s+")
# Split clauses on sentence delimiters while preserving decimals like 94.2%
_CLAUSE_SPLIT_RE = re.compile(r"(?:\n+|;\s*|(?<!\d)\.(?!\d)\s*|!\s+|\?\s+)")

# Distinct clause-exclusion categories so explanations accurately reflect excluded evidence.
_HYPOTHETICAL_RE = re.compile(
    r"(?i)\b(?:"
    r"if\s+(?:the\s+)?[a-z0-9_-]+\s+(?:fails?|exceeds?|reaches?|spikes?|drops?)|"
    r"in\s+case\s+of|would\s+(?:cause|trigger|result|lead)|could\s+potentially|"
    r"might\s+(?:cause|trigger|lead)|hypothetically|simulated\s+drill|"
    r"planned\s+(?:test|drill|exercise)|scheduled\s+(?:test|drill|maintenance)|"
    r"what\s+if"
    r")\b"
)
_POST_TRIAGE_RE = re.compile(
    r"(?i)\b(?:"
    r"root\s+cause\s*:|root\s+cause\s+(?:was\s+)?identified\b|"
    r"postmortem\s+(?:showed|confirmed|found)\b"
    r")"
)
_REMEDIATION_RE = re.compile(
    r"(?i)\b(?:"
    r"remediation\s+steps?|scaled\s+deployment|rolled\s+back|"
    r"flushed\s+[a-z0-9_.\-\s]+cache|terminated\s+idle|"
    r"captured\s+heap\s+dump|gracefully\s+drained|"
    r"triggered\s+(?:low[- ]risk\s+)?(?:replica\s+)?resync|"
    r"restarted\s+(?:the\s+)?(?:service|pod|container)|"
    r"applied\s+(?:acl\s+)?patch|hot[- ]reloaded"
    r")\b"
)
_RECOVERY_RE = re.compile(
    r"(?i)\b(?:"
    r"stabilized\s+at|returned\s+to|converged\s+to|back\s+to\s+normal|"
    r"post[- ]fix|post[- ]drain|verified\s+recovered|verified\s+[a-z0-9_.\-]+\s+headroom|"
    r"no\s+longer|already\s+recovered|cleared\s+automatically|"
    r"healthy\s+replication|0\s*ms\s+lag|replication\s+lag\s+(?:is\s+)?0"
    r")\b"
)
_HISTORICAL_RE = re.compile(
    r"(?i)\b(?:"
    r"previously|historical(?:ly)?|last\s+week|yesterday|last\s+month|"
    r"used\s+to\s+have|resolved\s+yesterday"
    r")\b"
)
_NEGATION_RE = re.compile(
    r"(?i)(?:^|[\s(\[,])(?:no|not|without|never|none|zero|absent|disabled|false)\b|=\s*false\b|:\s*0\s*$"
)
_TRUE_FAILURE_NEGATION_RE = re.compile(
    r"(?i)\b(?:"
    r"no\s+more\s+connections|no\s+available\s+(?:database\s+)?connections|"
    r"no\s+space\s+left|no\s+route\s+to\s+host|not\s+ready|"
    r"configmap\s+not\s+found|"
    r"cannot|unable\s+to|could\s+not|failed\s+to|did\s+not"
    r")\b"
)

_HTTP_STATUS_RE = re.compile(
    r"(?i)(?:\bhttp[/\s]?(?:1\.[01]|2)?\s*[:=]?\s*|\bstatus(?:\s+code)?\s*[:=]?\s*|\b)([45]\d{2})\b"
)
_HTTP_GENERIC_RE = re.compile(r"(?i)\b([45]xx)\b")
_HTTP_CONTEXT_RE = re.compile(
    r"(?i)\b(?:http|https|status|bad\s+gateway|gateway\s+timeout|service\s+unavailable|"
    r"internal\s+server\s+error|too\s+many\s+requests|unauthorized|forbidden|"
    r"response|nginx|proxy|ingress|api|5xx|4xx|rate)\b"
)

_METRIC_NUMBER_RE = re.compile(
    r"(?i)^\s*([+-]?\d+(?:[.,]\d+)?)\s*(k|m|ms|s|sec|secs|seconds?|d|day|days|%|pct|gb|mb|kb|msgs?)?\s*$"
)

# Quantitative patterns extracted from active text with explicit provenance.
_TEXT_QUANT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "disk_usage_pct",
        "%",
        re.compile(
            r"(?i)\b(?:disk\s+(?:usage|utilization|space)|filesystem|/var/log(?:\s+usage)?)\s+(?:is\s+)?(?:at|reached|exceeded|crossed|full\s+at)?\s*(\d{1,3}(?:\.\d+)?)\s*%(?:\s*full)?"
        ),
    ),
    (
        "disk_usage_pct",
        "%",
        re.compile(r"(?i)\bfilesystem\s+(\d{1,3}(?:\.\d+)?)\s*%\s*full\b"),
    ),
    (
        "cpu_usage_pct",
        "%",
        re.compile(
            r"(?i)\bcpu(?:\s+(?:usage|utilization|load))?\s+(?:is\s+)?(?:at|exceeded|reached|crossed|pegged\s+at|above|>)\s*(\d{1,3}(?:\.\d+)?)\s*%"
        ),
    ),
    (
        "memory_usage_pct",
        "%",
        re.compile(
            r"(?i)\b(?:memory|rss\s+memory|heap|node\s+memory)(?:\s+(?:usage|utilization))?\s+(?:is\s+)?(?:at|exceeded|reached|crossed|above|>)\s*(\d{1,3}(?:\.\d+)?)\s*%"
        ),
    ),
    (
        "cert_expiry_days",
        "days",
        re.compile(
            r"(?i)\b(?:certificate|cert)\s+(?:is\s+)?(?:expiring|expires|validity\s+ending)\s+(?:in\s+)?(\d+(?:\.\d+)?)\s*(d|day|days)\b"
        ),
    ),
    (
        "packet_loss_pct",
        "%",
        re.compile(
            r"(?i)\bpacket\s+loss\s*(?:is\s+|at\s+|of\s+|above\s+|exceeds?\s+|>\s*|>=?\s*|=\s*)?(\d+(?:\.\d+)?)\s*(%)"
        ),
    ),
    (
        "replication_lag_s",
        "s",
        re.compile(
            r"(?i)\b(?:replication|replica)\s+lag\s*(?:>|>=|is|at|of|greater\s+than|exceeds?|exceeded)?\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|secs|seconds?)\b"
        ),
    ),
    (
        "consumer_lag_msgs",
        "msgs",
        re.compile(
            r"(?i)(?:\b(?:consumer|message)\s+lag\s*(?:=|is\s+|at\s+|of\s+|>\s*|>=?\s*)([\d,]+(?:\.\d+)?)(?!\s*(?:ms|s|sec|secs|seconds?|min|mins|minutes?)\b)\s*(k|m|msgs?)?\b|\blag\s*(?:=|is\s+|at\s+|of\s+|>\s*|>=?\s*)([\d,]+(?:\.\d+)?)\s*(msgs?)\b)"
        ),
    ),
    (
        "gc_pause_ms",
        "ms",
        re.compile(
            r"(?i)\bgc\s+pause\s+(?:latency\s+)?(?:of\s+|is\s+|at\s+)?([\d,]+(?:\.\d+)?)\s*(ms|s|sec|seconds?)\b"
        ),
    ),
)


@dataclass(frozen=True)
class ParsedMetric:
    """Structured numeric metric from telemetry/metric objects."""

    name: str
    value: float
    unit: str | None
    raw_value: str


@dataclass(frozen=True)
class TextQuantity:
    """Quantitative observation extracted from text with explicit provenance."""

    kind: str
    value: float
    unit: str
    raw_match: str
    bucket: str
    source_field: str
    start: int = -1
    end: int = -1


@dataclass(frozen=True)
class HttpStatusObservation:
    """HTTP status code observation retaining originating bucket and source field."""

    code: str
    bucket: str
    source_field: str
    start: int = -1
    end: int = -1


@dataclass(frozen=True)
class SuppressedClause:
    """Excluded clause with its exclusion reason."""

    reason: str
    source_field: str
    snippet: str


@dataclass(frozen=True)
class ExtractedFeatures:
    """Immutable, bounded feature bundle extracted from a NormalizedIncident."""

    incident_id: str
    source: str
    alert_name: str
    title: str
    description_active: str
    logs_active: tuple[str, ...]
    labels_annotations_text: str
    labels_annotations_map: dict[str, str]
    context_text: str
    context_map: dict[str, str]
    metrics: tuple[ParsedMetric, ...]
    metrics_text: str
    text_quantities: tuple[TextQuantity, ...]
    http_status_codes: frozenset[str]
    http_status_observations: tuple[HttpStatusObservation, ...] = field(default_factory=tuple)
    logs_active_indexed: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    suppressed_clauses: tuple[str, ...] = field(default_factory=tuple)
    suppressed_details: tuple[SuppressedClause, ...] = field(default_factory=tuple)
    has_active_signal: bool = False


def _clean_text(value: str | None, max_chars: int, *, preserve_newlines: bool = False) -> str:
    if not value:
        return ""
    sanitized = str(sanitize_payload(value)).replace("\x00", "")
    if preserve_newlines:
        sanitized = sanitized.replace("\r\n", "\n").replace("\r", "\n")
        return sanitized.strip()[:max_chars]
    return _WS_RE.sub(" ", sanitized).strip()[:max_chars]


def _classify_clause_exclusion(clause: str) -> str | None:
    if _HYPOTHETICAL_RE.search(clause):
        return "hypothetical"
    if _POST_TRIAGE_RE.search(clause):
        return "post_triage"
    if _REMEDIATION_RE.search(clause):
        return "remediation"
    if _RECOVERY_RE.search(clause):
        return "recovery"
    if _HISTORICAL_RE.search(clause):
        return "historical"
    if _NEGATION_RE.search(clause) and not _TRUE_FAILURE_NEGATION_RE.search(clause):
        return "negated"
    return None


def _filter_active_clauses(
    text: str,
    source_field: str,
    suppressed: list[str],
    suppressed_details: list[SuppressedClause],
) -> str:
    """Drop negated, historical, recovered, remediation, post-triage, and hypothetical clauses."""
    if not text:
        return ""
    active: list[str] = []
    for raw_clause in _CLAUSE_SPLIT_RE.split(text):
        clause = _WS_RE.sub(" ", raw_clause).strip()
        if not clause:
            continue
        reason = _classify_clause_exclusion(clause)
        if reason is not None:
            snippet = clause[:180]
            suppressed.append(snippet)
            suppressed_details.append(
                SuppressedClause(reason=reason, source_field=source_field, snippet=snippet)
            )
            continue
        active.append(clause)
    return " ".join(active)


def _parse_numeric_value(raw: Any) -> tuple[float, str | None] | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw), None
    if not isinstance(raw, str):
        return None
    match = _METRIC_NUMBER_RE.match(raw.replace(",", "").strip())
    if not match:
        return None
    num = float(match.group(1))
    unit_raw = (match.group(2) or "").lower()
    if unit_raw == "k":
        return num * 1000.0, "count"
    if unit_raw == "m":
        return num * 1_000_000.0, "count"
    if unit_raw in ("%", "pct"):
        return num, "%"
    if unit_raw == "ms":
        return num, "ms"
    if unit_raw in ("s", "sec", "secs", "second", "seconds"):
        return num, "s"
    if unit_raw in ("d", "day", "days"):
        return num, "days"
    if unit_raw in ("msg", "msgs"):
        return num, "msgs"
    return num, unit_raw or None


def _extract_metrics(raw_metrics: list[dict[str, Any]]) -> tuple[tuple[ParsedMetric, ...], str]:
    parsed: list[ParsedMetric] = []
    text_parts: list[str] = []
    for entry in raw_metrics[:50]:
        if not isinstance(entry, dict):
            continue
        name = _clean_text(str(entry.get("label") or entry.get("name") or ""), 128)
        raw_val = entry.get("value")
        sub = _clean_text(str(entry.get("sub") or entry.get("sublabel") or ""), 128)
        if name and raw_val is not None:
            raw_val_str = _clean_text(str(raw_val), 64)
            if re.search(r"(?i)\b(?:baseline|target|threshold)\b", name):
                continue
            num_info = _parse_numeric_value(raw_val)
            if num_info is not None:
                val, unit = num_info
                if val == 0.0 and re.search(r"(?i)\b(?:post[- ]fix|post[- ]drain|healthy|baseline)\b", sub):
                    continue
                if unit is None and name.lower().endswith(("_pct", "percent", "usage")):
                    unit = "%"
                parsed.append(ParsedMetric(name=name, value=val, unit=unit, raw_value=raw_val_str))
            text_parts.append(f"{name}={raw_val_str}")
        elif name:
            text_parts.append(name)
    return tuple(parsed), " ".join(text_parts)


def _extract_text_quantities(
    segments: list[tuple[str, str, str]],
) -> tuple[TextQuantity, ...]:
    """Extract quantitative observations from active text while keeping provenance."""
    found: list[TextQuantity] = []
    for bucket, source_field, text in segments:
        if not text:
            continue
        for kind, canonical_unit, pattern in _TEXT_QUANT_PATTERNS:
            for m in pattern.finditer(text):
                groups = m.groups()
                raw_num_match = next(
                    (groups[i] for i in range(0, len(groups), 2) if groups[i] is not None),
                    None,
                )
                if raw_num_match is None:
                    continue
                raw_num = raw_num_match.replace(",", "")
                try:
                    value = float(raw_num)
                except ValueError:
                    continue
                unit_token = next(
                    (groups[i] for i in range(1, len(groups), 2) if groups[i] is not None),
                    "",
                ).lower()
                if kind == "replication_lag_s" and unit_token == "ms":
                    value = value / 1000.0
                elif kind == "gc_pause_ms" and unit_token in ("s", "sec", "seconds", "second"):
                    value = value * 1000.0
                elif kind == "consumer_lag_msgs":
                    if unit_token == "k":
                        value = value * 1000.0
                    elif unit_token == "m":
                        value = value * 1_000_000.0
                found.append(
                    TextQuantity(
                        kind=kind,
                        value=value,
                        unit=canonical_unit,
                        raw_match=m.group(0)[:120],
                        bucket=bucket,
                        source_field=source_field,
                        start=m.start(),
                        end=m.end(),
                    )
                )
    return tuple(found)


_REGISTERED_HTTP_ERROR_CODES: frozenset[str] = frozenset(
    {
        # IANA registered HTTP 4xx client error status codes
        "400", "401", "402", "403", "404", "405", "406", "407", "408", "409",
        "410", "411", "412", "413", "414", "415", "416", "417", "418",
        "421", "422", "423", "424", "425", "426", "428", "429", "431", "451",
        # IANA registered HTTP 5xx server error status codes
        "500", "501", "502", "503", "504", "505", "506", "507", "508", "510", "511",
    }
)


def _extract_http_observations(
    segments: list[tuple[str, str, str]],
) -> tuple[frozenset[str], tuple[HttpStatusObservation, ...]]:
    codes: set[str] = set()
    observations: list[HttpStatusObservation] = []
    seen_obs: set[tuple[str, str, str]] = set()
    for bucket, source_field, text in segments:
        if not text:
            continue
        has_context = bool(_HTTP_CONTEXT_RE.search(text))
        for m in _HTTP_GENERIC_RE.finditer(text):
            code = m.group(1).lower()
            codes.add(code)
            key = (code, bucket, source_field)
            if key not in seen_obs:
                seen_obs.add(key)
                observations.append(
                    HttpStatusObservation(code=code, bucket=bucket, source_field=source_field)
                )
        if not has_context:
            continue
        for m in _HTTP_STATUS_RE.finditer(text):
            code = m.group(1)
            if code in _REGISTERED_HTTP_ERROR_CODES:
                codes.add(code)
                key = (code, bucket, source_field)
                if key not in seen_obs:
                    seen_obs.add(key)
                    observations.append(
                        HttpStatusObservation(code=code, bucket=bucket, source_field=source_field)
                    )
    return frozenset(codes), tuple(observations)


def extract_features(incident: NormalizedIncident) -> ExtractedFeatures:
    """Extract deterministic, sanitized classification features without mutating input.

    NOTE: incident.metadata (including supplemental_payload from conflicting
    request fields) is intentionally NEVER read as positive evidence.
    """
    suppressed: list[str] = []
    suppressed_details: list[SuppressedClause] = []

    alert_name = _clean_text(incident.alert_name, 200)
    raw_title = _clean_text(incident.title, MAX_TITLE_CHARS, preserve_newlines=True)
    title_active = _filter_active_clauses(raw_title, "title", suppressed, suppressed_details)

    raw_desc = _clean_text(incident.description, MAX_DESCRIPTION_CHARS, preserve_newlines=True)
    desc_active = _filter_active_clauses(raw_desc, "description", suppressed, suppressed_details)

    active_logs: list[str] = []
    log_segments: list[tuple[str, str, str]] = []
    for idx, line in enumerate(incident.logs[:MAX_LOG_LINES]):
        cleaned_line = _clean_text(line, MAX_LOG_LINE_CHARS, preserve_newlines=True)
        filtered = _filter_active_clauses(
            cleaned_line, f"logs[{idx}]", suppressed, suppressed_details
        )
        if filtered:
            active_logs.append(filtered)
            log_segments.append(("logs", f"logs[{idx}]", filtered))

    la_map: dict[str, str] = {}
    la_parts: list[str] = []
    for source_dict in (incident.labels, incident.annotations):
        for k, v in sorted(source_dict.items(), key=lambda kv: str(kv[0])):
            ck = _clean_text(str(k), 100)
            cv_raw = _clean_text(str(v), 500, preserve_newlines=True)
            if ck and cv_raw:
                filtered_val = _filter_active_clauses(
                    cv_raw, f"labels_annotations.{ck}", suppressed, suppressed_details
                )
                if filtered_val:
                    la_map[ck.lower()] = filtered_val
                    la_parts.append(f"{ck}={filtered_val}")

    ctx_map: dict[str, str] = {}
    ctx_parts: list[str] = []
    for key, val in (
        ("service", incident.service),
        ("host", incident.host),
        ("environment", incident.environment),
    ):
        cleaned = _clean_text(val, 255)
        if cleaned:
            ctx_map[key] = cleaned
            ctx_parts.append(cleaned)

    metrics, metrics_text = _extract_metrics(incident.metrics)
    text_quantities = _extract_text_quantities(
        [
            ("title", "title", title_active),
            ("description", "description", desc_active),
            *log_segments,
        ]
    )
    http_codes, http_observations = _extract_http_observations(
        [
            ("title", "title", title_active),
            ("description", "description", desc_active),
            *log_segments,
            ("labels_annotations", "labels_annotations", " ".join(la_parts)),
        ]
    )

    has_active_signal = any(
        (
            alert_name,
            title_active,
            desc_active,
            active_logs,
            la_parts,
            metrics,
            text_quantities,
            http_codes,
        )
    )

    return ExtractedFeatures(
        incident_id=incident.incident_id,
        source=incident.source,
        alert_name=alert_name,
        title=title_active,
        description_active=desc_active,
        logs_active=tuple(active_logs),
        labels_annotations_text=" ".join(la_parts),
        labels_annotations_map=la_map,
        context_text=" ".join(ctx_parts),
        context_map=ctx_map,
        metrics=metrics,
        metrics_text=metrics_text,
        text_quantities=text_quantities,
        http_status_codes=http_codes,
        http_status_observations=http_observations,
        logs_active_indexed=tuple((sf, text) for _b, sf, text in log_segments),
        suppressed_clauses=tuple(suppressed),
        suppressed_details=tuple(suppressed_details),
        has_active_signal=has_active_signal,
    )
