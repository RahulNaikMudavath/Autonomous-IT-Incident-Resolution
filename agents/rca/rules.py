"""Deterministic, rule-based diagnostic reasoning engine for Agent 02."""

from dataclasses import dataclass
import re
from typing import Any

from agents.rca.schemas import ConfidenceLabel, RCACategory, RCAResultPayload


@dataclass(frozen=True)
class DiagnosticRule:
    """Single deterministic root-cause diagnostic rule."""

    rule_id: str
    category: RCACategory
    display_name: str
    specificity: int
    probable_root_cause: str
    recommended_actions: tuple[str, ...]
    # Tuple of (display_label, compiled_regex, is_specific_indicator)
    patterns: tuple[tuple[str, re.Pattern[str], bool], ...]


def _phrase_pattern(phrase: str) -> re.Pattern[str]:
    """Compile a case-insensitive regex with safe word boundaries."""
    escaped = re.escape(phrase.strip()).replace(r"\ ", r"\s+")
    return re.compile(rf"(?<![a-z0-9]){escaped}(?![a-z0-9])", re.IGNORECASE)


def _p(phrase: str, *, specific: bool = True) -> tuple[str, re.Pattern[str], bool]:
    return (phrase, _phrase_pattern(phrase), specific)


DIAGNOSTIC_RULES: tuple[DiagnosticRule, ...] = (
    DiagnosticRule(
        rule_id="RCA_DNS_001",
        category="dns",
        display_name="DNS",
        specificity=100,
        probable_root_cause="DNS resolver or configuration issue",
        recommended_actions=(
            "Verify DNS resolution for the affected hostname and dependencies",
            "Inspect DNS resolver configuration and upstream nameserver health",
            "Check DNS records and recent zone or TTL changes",
        ),
        patterns=(
            _p("dns failure"),
            _p("dns failed"),
            _p("dns error"),
            _p("dns timeout"),
            _p("name resolution failed"),
            _p("name resolution failure"),
            _p("name resolution"),
            _p("host not found"),
            _p("nxdomain"),
            _p("could not resolve"),
            _p("unable to resolve"),
            _p("dns", specific=False),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_DB_001",
        category="database",
        display_name="Database",
        specificity=95,
        probable_root_cause="Database availability, connection pool, or connectivity issue",
        recommended_actions=(
            "Verify database service availability and health",
            "Inspect database logs for connection, authentication, or resource errors",
            "Check network connectivity and database connection pool utilization",
        ),
        patterns=(
            _p("database connection failed"),
            _p("database connection timeout"),
            _p("database connection refused"),
            _p("cannot connect to the database"),
            _p("cannot connect to database"),
            _p("failed to connect to database"),
            _p("failed to connect to the database"),
            _p("database timeout"),
            _p("database unavailable"),
            _p("db connection failed"),
            _p("db connection timeout"),
            _p("db connection refused"),
            _p("db timeout"),
            _p("db unavailable"),
            _p("connection pool exhausted"),
            _p("connection pool exhaustion"),
            _p("database deadlock"),
            _p("query timeout"),
            _p("database error"),
            _p("database down"),
            _p("postgresql", specific=False),
            _p("postgres", specific=False),
            _p("mysql", specific=False),
            _p("mongodb", specific=False),
            _p("database", specific=False),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_AUTH_001",
        category="authentication",
        display_name="Authentication",
        specificity=90,
        probable_root_cause="Credential, authentication configuration, or authentication service issue",
        recommended_actions=(
            "Inspect authentication and identity provider logs",
            "Verify account status, lockouts, and credential validity",
            "Check authentication service configuration and token signing/expiry settings",
        ),
        patterns=(
            _p("authentication failed"),
            _p("authentication failure"),
            _p("auth failed"),
            _p("auth failure"),
            _p("login failure"),
            _p("login failed"),
            _p("invalid credentials"),
            _p("unauthorized access"),
            _p("invalid password"),
            _p("access denied"),
            _p("http 401"),
            _p("401 unauthorized"),
            _p("token expired"),
            _p("sso failed"),
            _p("ldap failed"),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_MEM_001",
        category="memory",
        display_name="Memory",
        specificity=85,
        probable_root_cause="Excessive memory consumption or a memory leak",
        recommended_actions=(
            "Inspect current memory utilization and swap usage",
            "Identify high-memory processes or containers and recent OOM events",
            "Review application logs for allocation spikes or memory leak indicators",
        ),
        patterns=(
            _p("out of memory"),
            _p("oom killer"),
            _p("oom-killer"),
            _p("oomkilled"),
            _p("oom"),
            _p("memory leak"),
            _p("high memory usage"),
            _p("high memory utilization"),
            _p("high memory"),
            _p("memory exhaustion"),
            _p("memory exhausted"),
            _p("memory pressure"),
            _p("heap exhausted"),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_DISK_001",
        category="disk",
        display_name="Disk / Storage",
        specificity=85,
        probable_root_cause="Storage exhaustion, potentially caused by log or data growth",
        recommended_actions=(
            "Check filesystem utilization and inode availability",
            "Identify large files, log directories, or temporary data consuming storage",
            "Review log rotation and data retention configuration",
        ),
        patterns=(
            _p("disk full"),
            _p("no space left on device"),
            _p("no space left on the device"),
            _p("no space left"),
            _p("storage exhausted"),
            _p("disk space exhausted"),
            _p("disk space full"),
            _p("high disk usage"),
            _p("high disk utilization"),
            _p("filesystem full"),
            _p("storage full"),
            _p("inode exhaustion"),
            _p("out of disk"),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_CPU_001",
        category="cpu",
        display_name="CPU",
        specificity=85,
        probable_root_cause="Resource-intensive workload or runaway process",
        recommended_actions=(
            "Inspect CPU-consuming processes and active threads on the affected host",
            "Review recent workload, traffic, or deployment changes",
            "Check CPU utilization, load average, and throttling metrics",
        ),
        patterns=(
            _p("high cpu utilization"),
            _p("high cpu usage"),
            _p("high cpu"),
            _p("cpu spike"),
            _p("processor utilization"),
            _p("cpu saturation"),
            _p("cpu utilization"),
            _p("cpu throttling"),
            _p("cpu exhaustion"),
            _p("cpu usage", specific=False),
            _p("cpu load", specific=False),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_NET_001",
        category="network",
        display_name="Network",
        specificity=60,
        probable_root_cause="Network connectivity or infrastructure issue",
        recommended_actions=(
            "Verify network connectivity and routing between affected components",
            "Inspect network interface, firewall, and load balancer configuration",
            "Review relevant network and gateway logs for drops or timeouts",
        ),
        patterns=(
            _p("network unreachable"),
            _p("packet loss"),
            _p("network disconnected"),
            _p("network failure"),
            _p("network timeout"),
            _p("no route to host"),
            _p("link down"),
            _p("connection timeout", specific=False),
            _p("connection timed out", specific=False),
        ),
    ),
    DiagnosticRule(
        rule_id="RCA_APP_001",
        category="application",
        display_name="Application / Service",
        specificity=55,
        probable_root_cause="Application service failure, resource saturation, or dependency failure",
        recommended_actions=(
            "Verify application service status and recent restart/crash events",
            "Inspect application logs for unhandled exceptions or startup errors",
            "Check downstream service dependencies and health probe responses",
        ),
        patterns=(
            _p("application down"),
            _p("service unavailable"),
            _p("http 503"),
            _p("503 service unavailable"),
            _p("service crashed"),
            _p("application crashed"),
            _p("application crash"),
            _p("crashloopbackoff"),
            _p("crash loop"),
            _p("service down"),
            _p("app down"),
            _p("http 502"),
            _p("http 500"),
            _p("connection refused", specific=False),
        ),
    ),
)

_DB_REFUSED_PATTERN = _phrase_pattern("connection refused")
_DB_CONTEXT_PATTERN = re.compile(
    r"(?<![a-z0-9])(database|db|postgres|postgresql|mysql|sqlite|mongodb|mariadb|oracle|rds|sql)(?![a-z0-9])",
    re.IGNORECASE,
)

# Map Agent 01 taxonomy subcategories/categories to Agent 02 diagnostic categories.
_AGENT01_SUBCATEGORY_MAP: dict[str, RCACategory] = {
    "HIGH_CPU": "cpu",
    "CPU_THROTTLING": "cpu",
    "HIGH_LOAD": "cpu",
    "HIGH_MEMORY": "memory",
    "MEMORY_LEAK": "memory",
    "OUT_OF_MEMORY": "memory",
    "NODE_MEMORY_PRESSURE": "memory",
    "DISK_SPACE_EXHAUSTION": "disk",
    "DISK_FAILURE": "disk",
    "FILESYSTEM_ERROR": "disk",
    "INODE_EXHAUSTION": "disk",
    "HIGH_DISK_IO": "disk",
    "STORAGE_LATENCY": "disk",
    "DNS_FAILURE": "dns",
    "NETWORK_UNREACHABLE": "network",
    "PACKET_LOSS": "network",
    "HIGH_LATENCY": "network",
    "CONNECTION_TIMEOUT": "network",
    "BANDWIDTH_SATURATION": "network",
    "CONNECTION_REFUSED": "network",
    "CONNECTION_POOL_EXHAUSTION": "database",
    "QUERY_TIMEOUT": "database",
    "DATABASE_UNAVAILABLE": "database",
    "REPLICATION_LAG": "database",
    "DEADLOCK": "database",
    "SLOW_QUERY": "database",
    "DATABASE_LOCK_CONTENTION": "database",
    "AUTHENTICATION_FAILURE": "authentication",
    "AUTHORIZATION_FAILURE": "authentication",
    "SUSPICIOUS_LOGIN": "authentication",
    "APPLICATION_CRASH": "application",
    "APPLICATION_UNAVAILABLE": "application",
    "APPLICATION_TIMEOUT": "application",
    "HTTP_5XX_ERROR": "application",
    "DEPENDENCY_FAILURE": "application",
    "SERVICE_UNAVAILABLE": "application",
    "POD_CRASH_LOOP": "application",
}

_AGENT01_CATEGORY_MAP: dict[str, RCACategory] = {
    "DATABASE": "database",
    "STORAGE": "disk",
    "NETWORK": "network",
    "APPLICATION": "application",
    "SECURITY": "authentication",
}

_RULES_BY_CATEGORY: dict[RCACategory, DiagnosticRule] = {
    rule.category: rule for rule in DIAGNOSTIC_RULES
}


def _normalize_text(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"\s+", " ", value.strip().lower())


def _extract_agent01_classification_hint(
    classification: dict[str, Any] | None,
) -> tuple[RCACategory | None, str | None, str | None]:
    if not isinstance(classification, dict):
        return None, None, None
    raw_cat = str(classification.get("category") or "").strip().upper() or None
    raw_sub = str(classification.get("subcategory") or "").strip().upper() or None
    status = str(classification.get("classification_status") or "").strip().upper()
    if status in ("DISABLED", "UNKNOWN", "INSUFFICIENT_EVIDENCE") or raw_cat in (None, "UNKNOWN"):
        return None, raw_cat, raw_sub
    mapped = _AGENT01_SUBCATEGORY_MAP.get(raw_sub or "")
    if mapped is None and raw_cat:
        mapped = _AGENT01_CATEGORY_MAP.get(raw_cat)
    return mapped, raw_cat, raw_sub


@dataclass(frozen=True)
class _RuleMatch:
    rule: DiagnosticRule
    matched_fields: tuple[tuple[str, str, bool], ...]  # (field_name, indicator, is_specific)
    distinct_indicators: frozenset[str]
    has_specific_indicator: bool
    has_primary_text_match: bool  # matched title or description (not just service)


class RCARuleEngine:
    """Deterministic rule-based root-cause diagnostic engine."""

    def analyze(
        self,
        *,
        incident_id: str,
        title: str | None,
        description: str | None,
        service: str | None = None,
        severity: str | None = None,
        upstream_execution_id: str | None = None,
        upstream_agent_id: str | None = None,
        classification: dict[str, Any] | None = None,
        correlated_incident_ids: list[str] | None = None,
        missing_optional_fields: list[str] | None = None,
    ) -> RCAResultPayload:
        norm_title = _normalize_text(title)
        norm_desc = _normalize_text(description)
        norm_service = _normalize_text(service)
        combined_text = " ".join(p for p in (norm_title, norm_desc, norm_service) if p)

        # Normalize optional fields tracking honestly.
        missing = list(missing_optional_fields or [])
        if not norm_service and "service" not in missing:
            missing.append("service")
        if not (severity or "").strip() and "severity" not in missing:
            missing.append("severity")
        if not isinstance(classification, dict) and "classification" not in missing:
            missing.append("classification")

        hint_cat, raw_a1_cat, raw_a1_sub = _extract_agent01_classification_hint(classification)
        db_context_present = bool(_DB_CONTEXT_PATTERN.search(combined_text)) or hint_cat == "database"

        # Evaluate every rule against title, description, and service independently.
        matches: list[_RuleMatch] = []
        for rule in DIAGNOSTIC_RULES:
            hits: list[tuple[str, str, bool]] = []
            seen_per_field: set[tuple[str, str]] = set()
            for field_name, text in (
                ("title", norm_title),
                ("description", norm_desc),
                ("service", norm_service),
            ):
                if not text:
                    continue
                for label, pattern, is_specific in rule.patterns:
                    if pattern.search(text):
                        if (field_name, label) not in seen_per_field:
                            seen_per_field.add((field_name, label))
                            hits.append((field_name, label, is_specific))

            # Handle "connection refused" with database context specifically as a database indicator.
            if rule.category == "database" and db_context_present:
                for field_name, text in (("title", norm_title), ("description", norm_desc)):
                    if text and _DB_REFUSED_PATTERN.search(text):
                        if (field_name, "connection refused") not in seen_per_field:
                            seen_per_field.add((field_name, "connection refused"))
                            hits.append((field_name, "connection refused", True))

            if not hits:
                continue

            # Ignore a lone generic database token (e.g. service="prod-db-02" or "database" alone)
            # when there is no actual DB failure symptom AND another rule matched with a specific symptom.
            distinct = frozenset(label for _, label, _ in hits)
            has_specific = any(spec for _, _, spec in hits)
            has_primary = any(f in ("title", "description") for f, _, _ in hits)
            matches.append(
                _RuleMatch(
                    rule=rule,
                    matched_fields=tuple(hits),
                    distinct_indicators=distinct,
                    has_specific_indicator=has_specific,
                    has_primary_text_match=has_primary,
                )
            )

        # Deterministic selection:
        # 1. Prefer rules with a specific indicator matched in title/description over generic/service-only matches.
        # 2. Prefer higher rule specificity (e.g., DNS > Database > Network/Application).
        # 3. Prefer more distinct indicators matched.
        # 4. Small tie-breaker if Agent 01 classification agrees (never overrides stronger text evidence!).
        def _sort_key(m: _RuleMatch) -> tuple[int, int, int, int, int]:
            primary_specific = 1 if (m.has_primary_text_match and m.has_specific_indicator) else 0
            any_specific = 1 if m.has_specific_indicator else 0
            a1_agrees = 1 if (hint_cat is not None and m.rule.category == hint_cat) else 0
            return (
                primary_specific,
                any_specific,
                m.rule.specificity,
                len(m.distinct_indicators),
                a1_agrees,
            )

        # Filter out pure generic "service name mentions database" if another rule has a real symptom.
        specific_matches = [m for m in matches if m.has_primary_text_match and m.has_specific_indicator]
        if specific_matches:
            selected = max(specific_matches, key=_sort_key)
        elif matches:
            # Bare "connection refused" with no DB context should check database vs application cleanly;
            # rule sort order already handles deterministic selection.
            selected = max(matches, key=_sort_key)
        else:
            selected = None

        upstream_class_summary: dict[str, Any] | None = None
        if raw_a1_cat:
            upstream_class_summary = {
                "category": raw_a1_cat,
                "subcategory": raw_a1_sub,
                "confidence_level": (
                    classification.get("confidence_level")
                    if isinstance(classification, dict)
                    else None
                ),
            }

        clean_correlated = [str(cid) for cid in (correlated_incident_ids or []) if str(cid).strip()]

        evidence: list[str] = []
        confidence: ConfidenceLabel

        if selected is not None:
            rule = selected.rule
            # Add factual evidence lines from matched fields only.
            for field_name, indicator, _ in selected.matched_fields[:6]:
                if field_name == "title":
                    evidence.append(f'Incident title matches indicator "{indicator}"')
                elif field_name == "description":
                    evidence.append(f'Incident description matches indicator "{indicator}"')
                else:
                    evidence.append(f'Affected service matches indicator "{indicator}"')

            if service:
                evidence.append(f'Affected service reported: "{service}"')

            if raw_a1_cat and hint_cat == rule.category:
                sub_part = f" / {raw_a1_sub}" if raw_a1_sub else ""
                evidence.append(f"Agent 01 classified the incident as {raw_a1_cat}{sub_part}")
            elif raw_a1_cat and hint_cat is not None and hint_cat != rule.category:
                sub_part = f" / {raw_a1_sub}" if raw_a1_sub else ""
                evidence.append(
                    f"Agent 01 reported classification {raw_a1_cat}{sub_part}, "
                    f"but direct incident text evidence favored {rule.display_name}"
                )

            if clean_correlated:
                evidence.append(
                    f"Agent 01 correlated {len(clean_correlated)} related incident(s): "
                    f"{', '.join(clean_correlated[:5])}"
                )

            # Honest heuristic confidence (never assign HIGH from a single keyword match!).
            a1_agrees = hint_cat is not None and hint_cat == rule.category
            a1_contradicts = hint_cat is not None and hint_cat != rule.category
            if (
                selected.has_primary_text_match
                and selected.has_specific_indicator
                and len(selected.distinct_indicators) >= 2
                and a1_agrees
                and not a1_contradicts
            ):
                confidence = "high"
            elif selected.has_primary_text_match and selected.has_specific_indicator:
                confidence = "medium"
            else:
                confidence = "low"

            return RCAResultPayload(
                agent_id="root_cause_analysis",
                incident_id=incident_id,
                status="completed",
                analysis_method="rule_based",
                category=rule.category,
                matched_rule_id=rule.rule_id,
                probable_root_cause=rule.probable_root_cause,
                confidence=confidence,
                evidence=evidence,
                recommended_actions=list(rule.recommended_actions),
                requires_manual_verification=True,
                upstream_execution_id=upstream_execution_id,
                upstream_agent_id=upstream_agent_id,
                upstream_classification=upstream_class_summary,
                upstream_correlated_incident_ids=clean_correlated,
                missing_optional_fields=missing,
            )

        # No text rule matched: fall back to Agent 01 classification only if valid & non-UNKNOWN.
        if hint_cat is not None and hint_cat in _RULES_BY_CATEGORY:
            rule = _RULES_BY_CATEGORY[hint_cat]
            sub_part = f" / {raw_a1_sub}" if raw_a1_sub else ""
            evidence.append(
                f"No direct keyword rule matched; using Agent 01 classification {raw_a1_cat}{sub_part} as a low-confidence hint"
            )
            if service:
                evidence.append(f'Affected service reported: "{service}"')
            if clean_correlated:
                evidence.append(
                    f"Agent 01 correlated {len(clean_correlated)} related incident(s): "
                    f"{', '.join(clean_correlated[:5])}"
                )
            return RCAResultPayload(
                agent_id="root_cause_analysis",
                incident_id=incident_id,
                status="completed",
                analysis_method="rule_based",
                category=rule.category,
                matched_rule_id=f"{rule.rule_id}_A1_HINT",
                probable_root_cause=rule.probable_root_cause,
                confidence="low",
                evidence=evidence,
                recommended_actions=list(rule.recommended_actions),
                requires_manual_verification=True,
                upstream_execution_id=upstream_execution_id,
                upstream_agent_id=upstream_agent_id,
                upstream_classification=upstream_class_summary,
                upstream_correlated_incident_ids=clean_correlated,
                missing_optional_fields=missing,
            )

        # Unknown incident fallback — never fabricate a root cause.
        evidence.append(
            "No diagnostic rule matched the provided incident title, description, service, or Agent 01 classification"
        )
        if service:
            evidence.append(f'Affected service reported: "{service}"')
        if clean_correlated:
            evidence.append(
                f"Agent 01 correlated {len(clean_correlated)} related incident(s): "
                f"{', '.join(clean_correlated[:5])}"
            )
        return RCAResultPayload(
            agent_id="root_cause_analysis",
            incident_id=incident_id,
            status="completed",
            analysis_method="rule_based",
            category="unknown",
            matched_rule_id="RCA_UNKNOWN_001",
            probable_root_cause="Insufficient evidence to determine a specific probable root cause",
            confidence="low",
            evidence=evidence,
            recommended_actions=[
                "Perform manual investigation of the affected component and recent events",
                "Collect relevant application, system, and infrastructure logs for the incident window",
                "Verify recent configuration changes, deployments, and dependency health",
            ],
            requires_manual_verification=True,
            upstream_execution_id=upstream_execution_id,
            upstream_agent_id=upstream_agent_id,
            upstream_classification=upstream_class_summary,
            upstream_correlated_incident_ids=clean_correlated,
            missing_optional_fields=missing,
        )


def analyze_incident_root_cause(
    *,
    incident_id: str,
    title: str | None,
    description: str | None,
    service: str | None = None,
    severity: str | None = None,
    upstream_execution_id: str | None = None,
    upstream_agent_id: str | None = None,
    classification: dict[str, Any] | None = None,
    correlated_incident_ids: list[str] | None = None,
    missing_optional_fields: list[str] | None = None,
) -> RCAResultPayload:
    """Convenience helper invoking the default deterministic RCARuleEngine."""
    return RCARuleEngine().analyze(
        incident_id=incident_id,
        title=title,
        description=description,
        service=service,
        severity=severity,
        upstream_execution_id=upstream_execution_id,
        upstream_agent_id=upstream_agent_id,
        classification=classification,
        correlated_incident_ids=correlated_incident_ids,
        missing_optional_fields=missing_optional_fields,
    )
