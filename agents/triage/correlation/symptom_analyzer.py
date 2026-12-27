"""Symptom, error signature, and cross-category compatibility analyzer (Step 1.6)."""

from dataclasses import dataclass

from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.text_normalizer import extract_technical_codes
from agents.triage.deduplication.text_similarity import combined_text_similarity

COMPATIBILITY_REGISTRY_VERSION = "1.0.0"

# Symmetric technical symptom compatibility table:
# (category_a_or_sub, category_b_or_sub) -> (score, rule_id, rationale)
_SYMPTOM_COMPATIBILITY_RULES: dict[tuple[str, str], tuple[float, str, str]] = {
    ("CONNECTION_POOL_EXHAUSTION", "CONNECTION_TIMEOUT"): (0.88, "SYM_COMPAT_DB_TIMEOUT", "Database pool exhaustion commonly causes connection timeouts."),
    ("CONNECTION_POOL_EXHAUSTION", "APPLICATION_TIMEOUT"): (0.88, "SYM_COMPAT_DB_APP_TO", "Database pool exhaustion commonly causes application timeouts."),
    ("CONNECTION_POOL_EXHAUSTION", "HTTP_5XX_ERROR"): (0.82, "SYM_COMPAT_DB_5XX", "Database exhaustion often propagates into HTTP 5xx errors."),
    ("DATABASE_UNAVAILABLE", "CONNECTION_TIMEOUT"): (0.90, "SYM_COMPAT_DBDOWN_TO", "Database unavailability causes downstream connection timeouts."),
    ("DATABASE_UNAVAILABLE", "APPLICATION_UNAVAILABLE"): (0.85, "SYM_COMPAT_DBDOWN_APP", "Database outage commonly makes dependent apps unavailable."),
    ("DATABASE_UNAVAILABLE", "HTTP_5XX_ERROR"): (0.82, "SYM_COMPAT_DBDOWN_5XX", "Database outage often surfaces as HTTP 5xx responses."),
    ("APPLICATION_TIMEOUT", "HTTP_5XX_ERROR"): (0.82, "SYM_COMPAT_TO_5XX", "Upstream timeouts often yield gateway HTTP 5xx errors."),
    ("CONNECTION_TIMEOUT", "HTTP_5XX_ERROR"): (0.80, "SYM_COMPAT_CTO_5XX", "Connection timeouts often yield gateway HTTP 5xx errors."),
    ("HTTP_5XX_ERROR", "APPLICATION_UNAVAILABLE"): (0.85, "SYM_COMPAT_5XX_UNAVAIL", "Sustained HTTP 5xx errors align with service unavailability."),
    ("HTTP_5XX_ERROR", "SERVICE_UNAVAILABLE"): (0.85, "SYM_COMPAT_5XX_SVC_UNAVAIL", "Sustained HTTP 5xx errors align with service unavailability."),
    ("DNS_FAILURE", "CONNECTION_TIMEOUT"): (0.90, "SYM_COMPAT_DNS_TO", "DNS failures directly trigger downstream connection timeouts."),
    ("DNS_FAILURE", "DEPENDENCY_FAILURE"): (0.85, "SYM_COMPAT_DNS_DEP", "DNS failures commonly cause dependency resolution failures."),
    ("DNS_FAILURE", "NETWORK_UNREACHABLE"): (0.78, "SYM_COMPAT_DNS_NET", "DNS failures can manifest alongside reachability errors."),
    ("NODE_MEMORY_PRESSURE", "POD_EVICTION"): (0.92, "SYM_COMPAT_NODE_EVICT", "Node memory pressure directly leads to pod evictions."),
    ("NODE_MEMORY_PRESSURE", "CONTAINER_RESTART"): (0.85, "SYM_COMPAT_NODE_RESTART", "Node memory pressure triggers container restarts."),
    ("NODE_MEMORY_PRESSURE", "POD_CRASH_LOOP"): (0.80, "SYM_COMPAT_NODE_CRASH", "Node memory pressure can trigger pod crash loops."),
    ("NODE_MEMORY_PRESSURE", "OUT_OF_MEMORY"): (0.88, "SYM_COMPAT_NODE_OOM", "Node memory pressure correlates with OOMKilled containers."),
    ("POD_EVICTION", "CONTAINER_RESTART"): (0.82, "SYM_COMPAT_EVICT_RESTART", "Pod evictions and container restarts frequently co-occur under shared node pressure."),
    ("POD_EVICTION", "POD_CRASH_LOOP"): (0.78, "SYM_COMPAT_EVICT_CRASH", "Pod evictions and crash loops commonly co-occur on degraded nodes."),
    ("CONTAINER_RESTART", "POD_CRASH_LOOP"): (0.84, "SYM_COMPAT_RESTART_CRASH", "Repeated container restarts directly align with pod crash loops."),
    ("BROKER_UNAVAILABLE", "CONSUMER_LAG"): (0.90, "SYM_COMPAT_BRK_LAG", "Message broker outage leads to consumer lag."),
    ("BROKER_UNAVAILABLE", "QUEUE_BACKLOG"): (0.90, "SYM_COMPAT_BRK_Q", "Message broker outage creates queue backlogs."),
    ("CONSUMER_LAG", "QUEUE_BACKLOG"): (0.85, "SYM_COMPAT_LAG_Q", "Consumer lag directly causes queue backlog growth."),
    ("DISK_SPACE_EXHAUSTION", "DATABASE_UNAVAILABLE"): (0.80, "SYM_COMPAT_DISK_DB", "Disk exhaustion can halt database writes and availability."),
    ("DISK_SPACE_EXHAUSTION", "FILESYSTEM_ERROR"): (0.85, "SYM_COMPAT_DISK_FS", "Disk saturation triggers filesystem write failures."),
    ("DISK_SPACE_EXHAUSTION", "APPLICATION_CRASH"): (0.72, "SYM_COMPAT_DISK_APP", "Disk exhaustion may cause application write errors/crashes."),
    ("DATABASE", "APPLICATION"): (0.68, "SYM_COMPAT_CAT_DB_APP", "Cross-category database and application symptoms are compatible."),
    ("NETWORK", "APPLICATION"): (0.65, "SYM_COMPAT_CAT_NET_APP", "Cross-category network and application symptoms are compatible."),
    ("NETWORK", "DATABASE"): (0.65, "SYM_COMPAT_CAT_NET_DB", "Cross-category network and database symptoms are compatible."),
    ("CONTAINER_ORCHESTRATION", "COMPUTE"): (0.65, "SYM_COMPAT_CAT_K8S_CMP", "Container orchestration and compute symptoms are compatible."),
    ("STORAGE", "DATABASE"): (0.68, "SYM_COMPAT_CAT_STR_DB", "Storage and database symptoms are compatible."),
    ("MESSAGING", "APPLICATION"): (0.62, "SYM_COMPAT_CAT_MSG_APP", "Messaging and application symptoms are compatible."),
    ("DEPLOYMENT", "APPLICATION"): (0.70, "SYM_COMPAT_CAT_DEP_APP", "Deployment and application regressions are compatible."),
    ("CONFIGURATION", "APPLICATION"): (0.65, "SYM_COMPAT_CAT_CFG_APP", "Configuration and application errors are compatible."),
    ("INFRASTRUCTURE", "APPLICATION"): (0.62, "SYM_COMPAT_CAT_INF_APP", "Infrastructure and application symptoms are compatible."),
}


_GENERIC_TOKENS: frozenset[str] = frozenset(
    {
        "error",
        "errors",
        "timeout",
        "timed",
        "restart",
        "restarted",
        "restarts",
        "loop",
        "failed",
        "failure",
        "spike",
        "high",
        "service",
        "unavailable",
        "issue",
        "alert",
        "detected",
        "generic",
        "observed",
        "reported",
        "warning",
        "critical",
        "problem",
        "incident",
        "system",
        "status",
    }
)


@dataclass(frozen=True)
class SymptomAnalysis:
    score: float | None
    text_similarity: float | None
    shared_error_codes: tuple[str, ...]
    shared_http_codes: tuple[str, ...]
    same_alert_signature: bool
    compatibility_rule_id: str | None
    has_common_symptom: bool
    has_common_error_signature: bool
    is_generic_only: bool
    corroboration_count: int
    explanation: str


class SymptomCorrelationAnalyzer:
    """Reuses Step 1.5 text similarity and code extraction + compatibility registry."""

    def __init__(self) -> None:
        self._dedup_text_policy = DeduplicationPolicy()

    def analyze(
        self,
        *,
        current_title: str,
        current_description: str,
        current_category: str | None,
        current_subcategory: str | None,
        current_alert_name: str | None,
        candidate_title: str,
        candidate_description: str,
        candidate_category: str | None,
        candidate_subcategory: str | None,
        candidate_alert_name: str | None,
        tentative_classification_hint: bool = False,
    ) -> SymptomAnalysis:
        curr_text = f"{current_title} {current_description}".strip()
        cand_text = f"{candidate_title} {candidate_description}".strip()

        title_sim, _ = combined_text_similarity(current_title, candidate_title, self._dedup_text_policy)
        desc_sim, _ = combined_text_similarity(current_description, candidate_description, self._dedup_text_policy)
        text_sim = None
        if title_sim is not None and desc_sim is not None:
            text_sim = round(0.65 * title_sim + 0.35 * desc_sim, 4)
        elif title_sim is not None:
            text_sim = title_sim
        elif desc_sim is not None:
            text_sim = desc_sim

        err_a, http_a = extract_technical_codes(curr_text)
        err_b, http_b = extract_technical_codes(cand_text)
        shared_err = tuple(sorted(set(err_a) & set(err_b)))
        shared_http = tuple(sorted(set(http_a) & set(http_b)))

        same_alert = bool(
            current_alert_name
            and candidate_alert_name
            and current_alert_name.strip().lower() == candidate_alert_name.strip().lower()
        )

        # Compatibility lookup (subcategory pair first, then category pair)
        compat_score: float | None = None
        compat_rule: str | None = None
        compat_reason: str | None = None
        for a, b in (
            (current_subcategory, candidate_subcategory),
            (candidate_subcategory, current_subcategory),
            (current_category, candidate_category),
            (candidate_category, current_category),
        ):
            if a and b and a != "UNKNOWN" and b != "UNKNOWN":
                if (a, b) in _SYMPTOM_COMPATIBILITY_RULES:
                    compat_score, compat_rule, compat_reason = _SYMPTOM_COMPATIBILITY_RULES[(a, b)]
                    break
        if compat_score is None and current_subcategory and candidate_subcategory:
            if current_subcategory == candidate_subcategory and current_subcategory != "UNKNOWN":
                compat_score = 0.85
                compat_rule = "SYM_COMPAT_SAME_SUBCATEGORY"
                compat_reason = f"Both incidents share subcategory {current_subcategory}."

        if compat_score is not None and tentative_classification_hint:
            compat_score = round(compat_score * 0.90, 4)
            if compat_reason:
                compat_reason = f"{compat_reason} (Derived from tentative classification signal.)"

        sig_score = 0.0
        if same_alert:
            sig_score = max(sig_score, 0.85)
        if shared_err:
            sig_score = max(sig_score, 0.80)
        if shared_http:
            # Generic HTTP 5xx/500 codes alone are weaker than specific error codes
            only_generic_http = all(c in ("500", "502", "503", "504") for c in shared_http)
            sig_score = max(sig_score, 0.55 if only_generic_http else 0.70)

        # Specificity & corroboration control (avoid generic text or single weak signal inflation)
        non_generic_tokens = [
            tok
            for tok in curr_text.lower().split()
            if len(tok) >= 4 and tok.strip(".,:;!?()[]{}") not in _GENERIC_TOKENS
        ]
        cand_tokens = {
            tok.strip(".,:;!?()[]{}")
            for tok in cand_text.lower().split()
            if len(tok) >= 4 and tok.strip(".,:;!?()[]{}") not in _GENERIC_TOKENS
        }
        shared_specific_tokens = sorted(set(t.strip(".,:;!?()[]{}") for t in non_generic_tokens) & cand_tokens)

        corroborating_signals = 0
        if compat_score is not None and compat_score >= 0.65:
            corroborating_signals += 1
        if shared_err or same_alert:
            corroborating_signals += 1
        if shared_http and (compat_score is not None or (text_sim is not None and text_sim >= 0.40)):
            corroborating_signals += 1
        if text_sim is not None and text_sim >= 0.40 and shared_specific_tokens:
            corroborating_signals += 1

        is_generic_only = bool(
            compat_score is None
            and not shared_err
            and not same_alert
            and (not shared_specific_tokens)
            and (text_sim is None or text_sim > 0.0)
        )

        signals = [s for s in (text_sim, compat_score, sig_score if sig_score > 0 else None) if s is not None]
        if not signals:
            score = None
        else:
            raw_best = max(signals)
            if is_generic_only:
                # Generic timeout/error/restart text alone cannot establish strong correlation
                score = round(min(0.45, raw_best), 4)
            elif corroborating_signals == 0:
                score = round(min(0.55, raw_best), 4)
            elif corroborating_signals == 1:
                score = round(min(0.88 if (compat_score is not None and not tentative_classification_hint) else 0.79, raw_best), 4)
            else:
                # Mild corroboration boost capped at 1.0 when >=2 independent symptom signals agree
                score = round(min(1.0, raw_best + 0.05), 4)

        has_common_symptom = bool(
            (not is_generic_only and text_sim is not None and text_sim >= 0.35 and shared_specific_tokens)
            or (compat_score is not None and compat_score >= 0.65)
        )
        has_common_error_signature = bool(shared_err or shared_http or same_alert)

        if compat_reason:
            explanation = compat_reason
        elif same_alert:
            explanation = f"Incidents share alert signature '{current_alert_name}'."
        elif shared_err:
            explanation = f"Incidents share error code(s): {', '.join(shared_err)}."
        elif is_generic_only and score is not None:
            explanation = f"Generic symptom overlap only (capped at {score:.2f}); insufficient specificity."
        elif text_sim is not None:
            explanation = f"Normalized symptom text similarity is {text_sim:.2f}."
        else:
            explanation = "Insufficient symptom evidence for comparison."

        return SymptomAnalysis(
            score=score,
            text_similarity=text_sim,
            shared_error_codes=shared_err,
            shared_http_codes=shared_http,
            same_alert_signature=same_alert,
            compatibility_rule_id=compat_rule,
            has_common_symptom=has_common_symptom,
            has_common_error_signature=has_common_error_signature,
            is_generic_only=is_generic_only,
            corroboration_count=corroborating_signals,
            explanation=explanation,
        )
