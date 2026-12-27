"""Minimal sequential two-agent orchestration service (Agent 01 -> Agent 02)."""

from datetime import datetime, timezone
import threading
from typing import Any
import uuid

from agents.core.config import AgentFoundationConfig, load_agent_config
from agents.core.contracts import AgentExecuteRequest
from agents.core.enums import ExecutionStatus
from agents.core.exceptions import (
    AgentAuthorizationError,
    AgentDisabledError,
    AgentError,
    AgentExecutionConflictError,
    AgentIncidentNotFoundError,
    AgentInputValidationError,
)
from agents.core.registry import AgentRegistry, agent_registry, initialize_agent_registry
from agents.repositories.execution_repository import (
    AgentExecutionRepository,
    sanitize_execution_for_role,
)
from agents.services.execution_service import (
    AgentExecutionService,
    EXECUTE_ALLOWED_ROLES,
    TrustedActor,
    VIEW_ALLOWED_ROLES,
)


AGENT_01_ID = "triage_correlation"
AGENT_02_ID = "root_cause_analysis"

AGENT_DISPLAY_NAMES: dict[str, str] = {
    AGENT_01_ID: "Triage & Correlation Agent",
    AGENT_02_ID: "Root Cause Analysis Agent",
}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _validate_incident_id(incident_id: str) -> str:
    cleaned = (incident_id or "").strip()
    if not cleaned:
        raise AgentInputValidationError("incident_id must not be empty.")
    if len(cleaned) > 128:
        raise AgentInputValidationError("incident_id exceeds maximum length of 128 characters.")
    if any(ch.isspace() for ch in cleaned):
        raise AgentInputValidationError("incident_id must not contain whitespace.")
    return cleaned


def _build_viewer_safe_result(
    agent_id: str,
    raw_result: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Return a curated, non-sensitive summary for VIEWER users (no raw inputs/logs/emails)."""
    if not isinstance(raw_result, dict):
        return None

    if agent_id == AGENT_01_ID:
        safe: dict[str, Any] = {}
        raw_cls = raw_result.get("classification")
        if isinstance(raw_cls, dict):
            safe["classification"] = {
                k: raw_cls.get(k)
                for k in ("category", "subcategory", "category_display_name", "subcategory_display_name")
                if raw_cls.get(k) is not None
            }
        if raw_result.get("severity") is not None:
            safe["severity"] = raw_result.get("severity")
        if raw_result.get("priority") is not None:
            safe["priority"] = raw_result.get("priority")
        raw_norm = raw_result.get("normalized_incident")
        if isinstance(raw_norm, dict) and raw_norm.get("service"):
            safe["normalized_incident"] = {"service": str(raw_norm["service"])}
        raw_corr = raw_result.get("correlation")
        if isinstance(raw_corr, dict):
            safe["correlation"] = {
                k: raw_corr.get(k)
                for k in ("decision", "explanation")
                if raw_corr.get(k) is not None
            }
        if isinstance(raw_result.get("correlated_incident_ids"), list):
            safe["correlated_incident_ids"] = [
                str(cid) for cid in raw_result["correlated_incident_ids"]
            ]
        raw_ai = raw_result.get("ai_triage")
        if isinstance(raw_ai, dict):
            ai_safe: dict[str, Any] = {
                k: raw_ai.get(k)
                for k in (
                    "ai_enabled",
                    "ai_assisted",
                    "ai_status",
                    "summary",
                    "unverified_hypotheses",
                    "recommended_actions",
                    "missing_information",
                    "requires_human_review",
                    "review_reasons",
                    "provider",
                    "model",
                    "latency_ms",
                    "fallback_reason",
                )
                if raw_ai.get(k) is not None
            }
            if isinstance(raw_ai.get("classification"), dict):
                ai_safe["classification"] = {
                    k: raw_ai["classification"].get(k)
                    for k in ("category", "subcategory", "confidence", "reason")
                    if raw_ai["classification"].get(k) is not None
                }
            if isinstance(raw_ai.get("severity_assessment"), dict):
                ai_safe["severity_assessment"] = {
                    k: raw_ai["severity_assessment"].get(k)
                    for k in ("suggested_severity", "confidence", "reason")
                    if raw_ai["severity_assessment"].get(k) is not None
                }
            if isinstance(raw_ai.get("correlated_incidents"), list):
                ai_safe["correlated_incidents"] = [
                    {
                        k: item.get(k)
                        for k in ("incident_id", "relationship", "confidence", "reason")
                        if item.get(k) is not None
                    }
                    for item in raw_ai["correlated_incidents"]
                    if isinstance(item, dict) and item.get("incident_id")
                ]
            safe["ai_triage"] = ai_safe
        return safe

    if agent_id == AGENT_02_ID:
        return {
            k: raw_result.get(k)
            for k in (
                "agent_id",
                "incident_id",
                "status",
                "analysis_method",
                "category",
                "probable_root_cause",
                "confidence",
                "confidence_type",
                "requires_manual_verification",
                "evidence",
                "recommended_actions",
                "upstream_execution_id",
            )
            if raw_result.get(k) is not None
        }

    return None


def _format_agent_summary(
    record: dict[str, Any] | None,
    *,
    role: str,
) -> dict[str, Any] | None:
    if record is None:
        return None
    is_viewer = role.strip().upper() == "VIEWER"
    sanitized = sanitize_execution_for_role(record, role)
    raw_output_data = record.get("output_data")
    sanitized_output = sanitized.get("output_data")
    result_data: dict[str, Any] | None = None
    warnings: list[str] = []
    if isinstance(raw_output_data, dict):
        raw_result = raw_output_data.get("result")
        if isinstance(raw_result, dict):
            result_data = (
                _build_viewer_safe_result(str(sanitized.get("agent_id") or ""), raw_result)
                if is_viewer
                else raw_result
            )
        raw_warnings = raw_output_data.get("warnings")
        if isinstance(raw_warnings, list) and not is_viewer:
            warnings = [str(w) for w in raw_warnings]

    agent_id = str(sanitized.get("agent_id") or "")
    return {
        "agent_id": agent_id,
        "agent_name": AGENT_DISPLAY_NAMES.get(agent_id, agent_id),
        "agent_version": sanitized.get("agent_version"),
        "execution_id": sanitized.get("id"),
        "correlation_id": sanitized.get("correlation_id"),
        "status": sanitized.get("status"),
        "started_at": sanitized.get("started_at"),
        "completed_at": sanitized.get("completed_at"),
        "duration_ms": sanitized.get("duration_ms"),
        "error_code": sanitized.get("error_code"),
        "error_message": sanitized.get("error_message"),
        "result": result_data,
        "warnings": warnings,
        "output": None if is_viewer else sanitized_output,
        "sanitized": bool(sanitized.get("sanitized", False)),
    }


def _compact_correlation_summary(correlation: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep relevant correlation findings without bloating payload with rejected candidate dumps."""
    if not isinstance(correlation, dict):
        return None
    summary: dict[str, Any] = {}
    for key in (
        "decision",
        "correlation_score",
        "confidence",
        "confidence_level",
        "explanation",
        "related_incident_ids",
        "possible_incident_ids",
        "root_cause_candidates",
        "root_cause_ambiguous",
        "requires_human_review",
    ):
        if key in correlation:
            summary[key] = correlation[key]
    cand_summary = correlation.get("candidate_summary")
    if isinstance(cand_summary, dict):
        summary["candidate_summary"] = {
            k: cand_summary.get(k)
            for k in ("retrieved", "evaluated", "rejected", "coverage_status")
            if k in cand_summary
        }
    return summary


def _compact_ai_triage_summary(ai_triage: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep validated AI triage handoff compact and explicitly tagged as unverified."""
    if not isinstance(ai_triage, dict):
        return None
    summary: dict[str, Any] = {
        "ai_enabled": bool(ai_triage.get("ai_enabled", False)),
        "ai_assisted": bool(ai_triage.get("ai_assisted", False)),
        "ai_status": ai_triage.get("ai_status"),
        "advisory_label": "UNVERIFIED_AI_RECOMMENDATIONS",
        "requires_human_review": bool(ai_triage.get("requires_human_review", False)),
    }
    if ai_triage.get("summary"):
        summary["summary"] = str(ai_triage["summary"])[:800]
    if isinstance(ai_triage.get("unverified_hypotheses"), list):
        summary["unverified_hypotheses"] = [
            str(h)[:240] for h in ai_triage["unverified_hypotheses"][:6]
        ]
    if isinstance(ai_triage.get("recommended_actions"), list):
        summary["recommended_actions"] = [
            str(a)[:240] for a in ai_triage["recommended_actions"][:8]
        ]
    if isinstance(ai_triage.get("correlated_incidents"), list):
        summary["ai_correlated_incident_ids"] = [
            str(item.get("incident_id"))
            for item in ai_triage["correlated_incidents"]
            if isinstance(item, dict) and item.get("incident_id")
        ][:10]
    if isinstance(ai_triage.get("hybrid_decision"), dict):
        summary["hybrid_decision"] = ai_triage["hybrid_decision"]
    return summary


def _build_agent_02_payload(
    *,
    incident: dict[str, Any],
    agent_01_execution_id: str,
    agent_01_output: dict[str, Any],
) -> dict[str, Any]:
    """Construct Agent 02 input strictly from authoritative incident + actual Agent 01 output."""
    a1_result = agent_01_output.get("result") if isinstance(agent_01_output.get("result"), dict) else {}
    classification = a1_result.get("classification") if isinstance(a1_result.get("classification"), dict) else None
    raw_correlation = a1_result.get("correlation") if isinstance(a1_result.get("correlation"), dict) else None
    compact_correlation = _compact_correlation_summary(raw_correlation)
    compact_ai = _compact_ai_triage_summary(a1_result.get("ai_triage"))
    correlated_ids = (
        [str(cid) for cid in a1_result.get("correlated_incident_ids", []) if str(cid).strip()]
        if isinstance(a1_result.get("correlated_incident_ids"), list)
        else []
    )

    compact_upstream_output: dict[str, Any] = {
        "schema_version": agent_01_output.get("schema_version", "1.0"),
        "execution_id": agent_01_execution_id,
        "agent_id": agent_01_output.get("agent_id", AGENT_01_ID),
        "agent_version": agent_01_output.get("agent_version"),
        "incident_id": agent_01_output.get("incident_id", str(incident["id"])),
        "status": agent_01_output.get("status"),
        "result": {
            "classification": classification,
            "severity": a1_result.get("severity"),
            "priority": a1_result.get("priority"),
            "correlation": compact_correlation,
            "correlated_incident_ids": correlated_ids,
            "ai_triage": compact_ai,
        },
        "warnings": (
            list(agent_01_output.get("warnings", []))[:10]
            if isinstance(agent_01_output.get("warnings"), list)
            else []
        ),
    }

    title = str(incident.get("title") or "").strip()
    description = str(incident.get("summary_text") or incident.get("title") or "").strip()
    service = str(incident.get("service") or "").strip() or None
    severity = str(incident.get("severity") or "").strip() or None

    metadata: dict[str, Any] = {}
    if incident.get("service_detail"):
        metadata["service_detail"] = str(incident["service_detail"])
    if incident.get("status"):
        metadata["incident_status"] = str(incident["status"])
    if incident.get("opened_at"):
        metadata["opened_at"] = str(incident["opened_at"])
    if incident.get("execution_mode"):
        metadata["execution_mode"] = str(incident["execution_mode"])

    return {
        "incident_id": str(incident["id"]),
        "title": title,
        "description": description,
        "severity": severity,
        "service": service,
        "metadata": metadata,
        "upstream_execution_id": agent_01_execution_id,
        "upstream_agent_id": AGENT_01_ID,
        "upstream_output": compact_upstream_output,
        "classification": classification,
        "correlation": compact_correlation,
        "correlated_incident_ids": correlated_ids,
        "ai_triage": compact_ai,
    }


class TwoAgentAnalysisService:
    """Orchestrates sequential execution of Agent 01 followed by Agent 02."""

    def __init__(
        self,
        *,
        registry: AgentRegistry | None = None,
        repository: AgentExecutionRepository | None = None,
        execution_service: AgentExecutionService | None = None,
    ) -> None:
        self.registry = registry if registry is not None else agent_registry
        self.repository = repository if repository is not None else AgentExecutionRepository()
        self.execution_service = (
            execution_service
            if execution_service is not None
            else AgentExecutionService(registry=self.registry, repository=self.repository)
        )
        self._inflight_lock = threading.Lock()
        self._inflight_incidents: set[str] = set()

    def _acquire_incident_slot(self, incident_id: str) -> None:
        with self._inflight_lock:
            if incident_id in self._inflight_incidents:
                raise AgentExecutionConflictError(
                    f"Analysis is already running for incident '{incident_id}'. Please wait for it to complete."
                )
            self._inflight_incidents.add(incident_id)

    def _release_incident_slot(self, incident_id: str) -> None:
        with self._inflight_lock:
            self._inflight_incidents.discard(incident_id)

    def _find_latest_by_correlation(
        self,
        *,
        incident_id: str,
        correlation_id: str,
        agent_id: str,
    ) -> dict[str, Any] | None:
        page = self.repository.list_executions(
            incident_id=incident_id,
            correlation_id=correlation_id,
            agent_id=agent_id,
            page=1,
            per_page=1,
        )
        items = page.get("items") or []
        return items[0] if items else None

    def _ensure_agents_ready(self, cfg: AgentFoundationConfig) -> None:
        initialize_agent_registry(self.registry)
        for aid in (AGENT_01_ID, AGENT_02_ID):
            agent = self.registry.get(aid)
            if not cfg.is_agent_enabled(aid):
                raise AgentDisabledError(
                    f"Required agent '{aid}' is currently disabled by configuration."
                )
            health = agent.health_check(cfg)
            if not health.ready:
                raise AgentDisabledError(
                    f"Required agent '{aid}' is not ready (status: {health.status})."
                )

    def run_analysis(
        self,
        *,
        incident_id: str,
        actor: TrustedActor,
        config: AgentFoundationConfig | None = None,
    ) -> dict[str, Any]:
        role = actor.role.strip().upper()
        if role not in EXECUTE_ALLOWED_ROLES:
            raise AgentAuthorizationError(
                f"Role '{role}' is not authorized to run incident analysis."
            )

        clean_incident_id = _validate_incident_id(incident_id)
        incident = self.repository.get_incident_by_id(clean_incident_id)
        if incident is None:
            raise AgentIncidentNotFoundError(
                f"Incident '{clean_incident_id}' not found."
            )

        cfg = config if config is not None else load_agent_config()
        self._ensure_agents_ready(cfg)

        self._acquire_incident_slot(clean_incident_id)
        correlation_id = str(uuid.uuid4())
        try:
            # Step 1: Execute Agent 01 (Triage & Correlation Agent)
            a1_request = AgentExecuteRequest(
                schema_version="1.0",
                incident_id=clean_incident_id,
                correlation_id=correlation_id,
                source="database",
                payload={},
            )
            try:
                a1_response = self.execution_service.execute_agent(
                    agent_id=AGENT_01_ID,
                    request=a1_request,
                    actor=actor,
                    config=cfg,
                )
            except AgentError as exc:
                failed_a1 = self._find_latest_by_correlation(
                    incident_id=clean_incident_id,
                    correlation_id=correlation_id,
                    agent_id=AGENT_01_ID,
                )
                return {
                    "incident_id": clean_incident_id,
                    "correlation_id": correlation_id,
                    "status": "failed",
                    "failed_stage": AGENT_01_ID,
                    "analyzed_at": _utc_iso(),
                    "retryable": True,
                    "error": {
                        "code": exc.code,
                        "message": exc.safe_message,
                        "failed_agent": AGENT_01_ID,
                    },
                    "agent_01": _format_agent_summary(failed_a1, role=role),
                    "agent_02": None,
                }

            a1_record = a1_response.execution
            a1_output_dict = (
                a1_response.output.model_dump(mode="json")
                if a1_response.output is not None
                else (a1_record.get("output_data") if isinstance(a1_record.get("output_data"), dict) else None)
            )
            a1_status = str(a1_record.get("status") or "").upper()
            if a1_status != ExecutionStatus.SUCCEEDED.value or not isinstance(a1_output_dict, dict):
                return {
                    "incident_id": clean_incident_id,
                    "correlation_id": correlation_id,
                    "status": "failed",
                    "failed_stage": AGENT_01_ID,
                    "analyzed_at": _utc_iso(),
                    "retryable": True,
                    "error": {
                        "code": str(a1_record.get("error_code") or "AGENT_01_FAILED"),
                        "message": str(
                            a1_record.get("error_message")
                            or "Agent 01 did not complete successfully; Agent 02 was not executed."
                        ),
                        "failed_agent": AGENT_01_ID,
                    },
                    "agent_01": _format_agent_summary(a1_record, role=role),
                    "agent_02": None,
                }

            # Step 2: Execute Agent 02 (Root Cause Analysis Agent) with ACTUAL Agent 01 output
            a1_exec_id = str(a1_record["id"])
            a2_payload = _build_agent_02_payload(
                incident=incident,
                agent_01_execution_id=a1_exec_id,
                agent_01_output=a1_output_dict,
            )
            a2_request = AgentExecuteRequest(
                schema_version="1.0",
                incident_id=clean_incident_id,
                correlation_id=correlation_id,
                source="database",
                payload=a2_payload,
            )
            try:
                a2_response = self.execution_service.execute_agent(
                    agent_id=AGENT_02_ID,
                    request=a2_request,
                    actor=actor,
                    config=cfg,
                )
            except AgentError as exc:
                failed_a2 = self._find_latest_by_correlation(
                    incident_id=clean_incident_id,
                    correlation_id=correlation_id,
                    agent_id=AGENT_02_ID,
                )
                return {
                    "incident_id": clean_incident_id,
                    "correlation_id": correlation_id,
                    "status": "partial_failure",
                    "failed_stage": AGENT_02_ID,
                    "analyzed_at": _utc_iso(),
                    "retryable": True,
                    "error": {
                        "code": exc.code,
                        "message": exc.safe_message,
                        "failed_agent": AGENT_02_ID,
                    },
                    "agent_01": _format_agent_summary(a1_record, role=role),
                    "agent_02": _format_agent_summary(failed_a2, role=role),
                }

            a2_record = a2_response.execution
            a2_status = str(a2_record.get("status") or "").upper()
            if a2_status != ExecutionStatus.SUCCEEDED.value:
                return {
                    "incident_id": clean_incident_id,
                    "correlation_id": correlation_id,
                    "status": "partial_failure",
                    "failed_stage": AGENT_02_ID,
                    "analyzed_at": _utc_iso(),
                    "retryable": True,
                    "error": {
                        "code": str(a2_record.get("error_code") or "AGENT_02_FAILED"),
                        "message": str(
                            a2_record.get("error_message")
                            or "Agent 02 did not complete successfully."
                        ),
                        "failed_agent": AGENT_02_ID,
                    },
                    "agent_01": _format_agent_summary(a1_record, role=role),
                    "agent_02": _format_agent_summary(a2_record, role=role),
                }

            return {
                "incident_id": clean_incident_id,
                "correlation_id": correlation_id,
                "status": "completed",
                "failed_stage": None,
                "analyzed_at": a2_record.get("completed_at") or _utc_iso(),
                "retryable": False,
                "error": None,
                "agent_01": _format_agent_summary(a1_record, role=role),
                "agent_02": _format_agent_summary(a2_record, role=role),
            }
        finally:
            self._release_incident_slot(clean_incident_id)

    def get_latest_analysis(
        self,
        *,
        incident_id: str,
        actor: TrustedActor,
    ) -> dict[str, Any]:
        role = actor.role.strip().upper()
        if role not in VIEW_ALLOWED_ROLES:
            raise AgentAuthorizationError("Not authorized to view incident analysis.")

        clean_incident_id = _validate_incident_id(incident_id)
        if not self.repository.incident_exists(clean_incident_id):
            raise AgentIncidentNotFoundError(
                f"Incident '{clean_incident_id}' not found."
            )

        # Fetch recent executions for this incident and prefer the latest matched workflow run.
        page = self.repository.list_executions(
            incident_id=clean_incident_id,
            page=1,
            per_page=50,
        )
        relevant = [
            item
            for item in (page.get("items") or [])
            if item.get("agent_id") in (AGENT_01_ID, AGENT_02_ID)
        ]
        if not relevant:
            return {
                "incident_id": clean_incident_id,
                "correlation_id": None,
                "status": "not_run",
                "failed_stage": None,
                "analyzed_at": None,
                "retryable": True,
                "error": None,
                "agent_01": None,
                "agent_02": None,
            }

        # Group by correlation_id while keeping newest-first order.
        newest_item = relevant[0]
        newest_corr = str(newest_item.get("correlation_id") or "")

        a1_rec: dict[str, Any] | None = None
        a2_rec: dict[str, Any] | None = None

        # Prefer executions sharing the newest correlation_id.
        if newest_corr:
            for item in relevant:
                if item.get("correlation_id") != newest_corr:
                    continue
                if item.get("agent_id") == AGENT_01_ID and a1_rec is None:
                    a1_rec = item
                elif item.get("agent_id") == AGENT_02_ID and a2_rec is None:
                    a2_rec = item

        # If the newest correlation_id only contains Agent 01 or Agent 02 (e.g., standalone run),
        # keep it accurately paired rather than mixing an unrelated older Agent 02 run.
        if a1_rec is None and a2_rec is None:
            for item in relevant:
                if item.get("agent_id") == AGENT_01_ID and a1_rec is None:
                    a1_rec = item
                elif item.get("agent_id") == AGENT_02_ID and a2_rec is None:
                    a2_rec = item

        a1_status = str(a1_rec.get("status") or "").upper() if a1_rec else None
        a2_status = str(a2_rec.get("status") or "").upper() if a2_rec else None

        overall_status: str
        failed_stage: str | None = None
        error_obj: dict[str, Any] | None = None
        retryable = False

        if a1_rec and a2_rec and a1_status == "SUCCEEDED" and a2_status == "SUCCEEDED":
            overall_status = "completed"
        elif a1_rec and a1_status != "SUCCEEDED":
            overall_status = "failed"
            failed_stage = AGENT_01_ID
            retryable = True
            error_obj = {
                "code": str(a1_rec.get("error_code") or "AGENT_01_FAILED"),
                "message": str(a1_rec.get("error_message") or "Agent 01 execution did not succeed."),
                "failed_agent": AGENT_01_ID,
            }
        elif a1_rec and a1_status == "SUCCEEDED" and a2_rec and a2_status != "SUCCEEDED":
            overall_status = "partial_failure"
            failed_stage = AGENT_02_ID
            retryable = True
            error_obj = {
                "code": str(a2_rec.get("error_code") or "AGENT_02_FAILED"),
                "message": str(a2_rec.get("error_message") or "Agent 02 execution did not succeed."),
                "failed_agent": AGENT_02_ID,
            }
        elif a1_rec and a1_status == "SUCCEEDED" and not a2_rec:
            overall_status = "partial_failure"
            failed_stage = AGENT_02_ID
            retryable = True
            error_obj = {
                "code": "AGENT_02_NOT_RUN",
                "message": "Agent 01 completed, but Agent 02 has not been executed for this run.",
                "failed_agent": AGENT_02_ID,
            }
        else:
            overall_status = "partial_failure" if a2_rec else "not_run"
            retryable = True

        analyzed_at = (
            (a2_rec.get("completed_at") or a2_rec.get("created_at"))
            if a2_rec
            else (a1_rec.get("completed_at") or a1_rec.get("created_at"))
            if a1_rec
            else None
        )

        return {
            "incident_id": clean_incident_id,
            "correlation_id": newest_corr or None,
            "status": overall_status,
            "failed_stage": failed_stage,
            "analyzed_at": analyzed_at,
            "retryable": retryable,
            "error": error_obj,
            "agent_01": _format_agent_summary(a1_rec, role=role),
            "agent_02": _format_agent_summary(a2_rec, role=role),
        }
