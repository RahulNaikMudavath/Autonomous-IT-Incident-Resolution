import asyncio
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, ValidationError

from agents.core.exceptions import AgentError
from agents.services.analysis_service import TwoAgentAnalysisService
from agents.services.execution_service import TrustedActor
from backend.app.config import settings
from backend.app.db.database import db_session
from backend.app.db.seed import seed_database
from backend.app.services.audit import AuditService, utc_iso
from backend.app.security.dependencies import (
    AuthenticatedUser,
    require_active_user,
    require_admin,
    require_role,
    verify_webhook_auth,
)
from backend.app.services.host_telemetry import SandboxTargetManager, get_live_host_metrics
from backend.app.services.idempotency import (
    ReservationHeartbeat,
    StaleReservationError,
    claim_or_wait,
    complete_reservation,
    release_reservation,
    upsert_webhook_delivery,
)
from backend.app.services.orchestrator import (
    ConflictError,
    MultiAgentOrchestrator,
    SCENARIO_PRESETS,
    UnsupportedScenarioError,
)
from backend.app.services.rag import KnowledgeBaseRAG

router = APIRouter(prefix="/api", tags=["api"])

orchestrator = MultiAgentOrchestrator()
rag_service = KnowledgeBaseRAG(orchestrator.gemini)
audit_service = AuditService()
sandbox_mgr = SandboxTargetManager()
analysis_service = TwoAgentAnalysisService()


def _analysis_error_response(exc: AgentError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.http_status,
        content={
            "detail": exc.safe_message,
            "error": {
                "code": exc.code,
                "message": exc.safe_message,
            },
        },
    )


class ApprovalDecisionRequest(BaseModel):
    action: str  # approve | reject | request_evidence
    note: str = ""
    actor: str | None = None
    simulate_validation_failure: bool | None = None
    simulate_execution_failure: str | None = None


class ExecutionModeRequest(BaseModel):
    execution_mode: str


class SimulatorRunRequest(BaseModel):
    scenario_key: str = "disk-full"
    target_service: str = "prod-db-02"
    severity: str = "High"
    require_human_approval: bool = True
    simulate_validation_failure: bool = False
    simulate_execution_failure: str | None = None
    execution_mode: str | None = None
    incident_id: str | None = None


class IncidentIngestRequest(BaseModel):
    title: str
    service: str
    severity: str = "High"
    raw_alerts: list[str] = []
    raw_logs: list[str] = []
    require_human_approval: bool = True
    simulate_validation_failure: bool = False
    simulate_execution_failure: str | None = None
    execution_mode: str | None = None
    actor: str | None = None


class KBDocumentCreateRequest(BaseModel):
    doc_id: str | None = None
    category: str = "Runbook"
    title: str
    summary: str
    owner: str = "sre-core"
    tags: list[str] = []
    steps: list[dict[str, Any]] = []


class IncidentActionRequest(BaseModel):
    actor: str | None = None


OPEN_INCIDENT_STATUSES = (
    "Investigating",
    "Awaiting Approval",
    "Approved",
    "Executing",
    "Validating",
    "Escalated",
    "Failed",
)


def get_sidebar_counts() -> dict[str, Any]:
    placeholders = ",".join("?" for _ in OPEN_INCIDENT_STATUSES)
    with db_session() as conn:
        open_count = conn.execute(
            f"SELECT COUNT(*) FROM incidents WHERE status IN ({placeholders})",
            OPEN_INCIDENT_STATUSES,
        ).fetchone()[0]
        pending_approvals = conn.execute(
            "SELECT COUNT(*) FROM approvals WHERE status IN ('Pending', 'Evidence Requested')"
        ).fetchone()[0]
        active_agents = conn.execute(
            "SELECT COUNT(*) FROM agents"
        ).fetchone()[0]
    return {
        "open_incidents": open_count,
        "pending_approvals": pending_approvals,
        "active_agents": active_agents,
        "gemini_live": orchestrator.gemini.is_live,
    }


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "gemini_live": orchestrator.gemini.is_live,
        "policy": settings.policy_version,
        "execution_mode": settings.execution_mode,
    }


def _agent_key_from_name(name: str) -> str:
    low = (name or "").lower()
    if "triage" in low:
        return "triage"
    if "investigat" in low:
        return "investigation"
    if "plan" in low or "remediation" in low:
        return "planner"
    if "exec" in low:
        return "executor"
    if "valid" in low:
        return "validation"
    return "orchestrator"


def _pipeline_id_from_name(name: str) -> str:
    return _agent_key_from_name(name)


def _format_bootstrap_payload() -> dict[str, Any]:
    with db_session() as conn:
        inc_rows = conn.execute("SELECT * FROM incidents ORDER BY opened_at DESC").fetchall()
        tl_rows = conn.execute("SELECT * FROM timeline_events ORDER BY id ASC").fetchall()
        hyp_rows = conn.execute("SELECT * FROM hypotheses ORDER BY rank ASC").fetchall()
        step_rows = conn.execute("SELECT * FROM remediation_steps ORDER BY step_order ASC").fetchall()
        apr_rows = conn.execute("SELECT * FROM approvals WHERE status IN ('Pending', 'Evidence Requested') ORDER BY requested_at DESC").fetchall()
        tr_rows = conn.execute("SELECT * FROM incident_transitions ORDER BY id ASC").fetchall()
        audit_rows = conn.execute("SELECT * FROM audit_events ORDER BY seq DESC").fetchall()
        agent_rows = conn.execute("SELECT * FROM agents").fetchall()
        kb_rows = conn.execute("SELECT * FROM kb_documents ORDER BY used_in_count DESC").fetchall()
        notif_rows = conn.execute(
            "SELECT * FROM notifications ORDER BY created_at DESC LIMIT 20"
        ).fetchall()

    tl_by_inc: dict[str, list[dict[str, Any]]] = {}
    for r in tl_rows:
        tl_by_inc.setdefault(r["incident_id"], []).append(dict(r))

    hyp_by_inc: dict[str, list[dict[str, Any]]] = {}
    for r in hyp_rows:
        hyp_by_inc.setdefault(r["incident_id"], []).append(dict(r))

    step_by_inc: dict[str, list[dict[str, Any]]] = {}
    for r in step_rows:
        step_by_inc.setdefault(r["incident_id"], []).append(dict(r))

    tr_by_inc: dict[str, list[dict[str, Any]]] = {}
    for r in tr_rows:
        tr_by_inc.setdefault(r["incident_id"], []).append(dict(r))

    apr_by_inc = {r["incident_id"]: dict(r) for r in apr_rows}

    incidents_out: list[dict[str, Any]] = []
    for r in inc_rows:
        d = dict(r)
        inc_id = d["id"]
        raw_pipe = json.loads(d.get("pipeline_json") or "[]")
        raw_ev = json.loads(d.get("evidence_json") or "{}")
        raw_val = json.loads(d.get("validation_json") or "{}")

        pipeline = [
            {
                "id": _pipeline_id_from_name(p.get("name", "")),
                "label": p.get("name", ""),
                "status": "In Progress" if p.get("status") == "Working" else p.get("status", "Pending"),
            }
            for p in raw_pipe
        ]

        timeline = []
        for t in tl_by_inc.get(inc_id, []):
            tone = t.get("dot_tone", "primary")
            st = "warning" if tone == "warning" else ("critical" if tone == "critical" else "ok")
            timeline.append({
                "id": f"tl-{t['id']}",
                "agent": t["agent_name"],
                "timestamp": t["timestamp_utc"],
                "summary": t["message"],
                "toolName": t["tool_call"].split("(")[0],
                "toolCall": f"{t['tool_call']}\n{t['tool_output']}",
                "status": st,
            })

        logs = []
        for l in raw_ev.get("logs", []):
            line = l.get("line", "")
            parts = line.split(" ", 3)
            ts = parts[0] if len(parts) > 0 else "00:00:00"
            src = parts[1].strip("[]") if len(parts) > 1 else d["service"]
            lvl = parts[2] if len(parts) > 2 and parts[2] in ("INFO", "WARN", "ERROR") else ("ERROR" if l.get("tone") == "critical" else ("WARN" if l.get("tone") == "warning" else "INFO"))
            msg = parts[3] if len(parts) > 3 else line
            logs.append({"timestamp": ts, "source": src, "level": lvl, "message": msg})

        metrics = [
            {
                "label": m.get("label", ""),
                "value": m.get("value", ""),
                "sublabel": m.get("sub", ""),
                "tone": "normal" if m.get("tone") in (None, "surface") else m.get("tone"),
            }
            for m in raw_ev.get("metrics", [])
        ]

        related_tickets = [
            {"id": rt.get("id", ""), "title": rt.get("title", ""), "status": rt.get("status", "Resolved")}
            for rt in raw_ev.get("tickets", [])
        ]

        rb = raw_ev.get("runbook", {})
        runbook_excerpt = {
            "id": rb.get("id", "RB-104"),
            "title": rb.get("title", "RB-104"),
            "matchRate": rb.get("match", "95% match"),
            "summary": rb.get("excerpt", ""),
        }

        hyps = [
            {
                "label": f"{h['rank']}. {h['title']}",
                "confidence": h["confidence_pct"],
                "tone": "primary" if idx == 0 else ("warning" if idx == 1 else "muted"),
            }
            for idx, h in enumerate(hyp_by_inc.get(inc_id, []))
        ]

        plan = [
            {
                "stepNumber": st["step_order"],
                "title": st["title"],
                "risk": st["risk_tier"],
                "tool": f"tool: {st['tool_name']}",
                "policyNote": st["policy_label"],
                "rollback": f"Rollback: {st['rollback_spec']}",
                "requiresApproval": st["status"] == "Needs Approval",
                "executed": st["status"] in ("Executed", "Auto-Approved"),
            }
            for st in step_by_inc.get(inc_id, [])
        ]

        pending_apr = apr_by_inc.get(inc_id)
        approval_gate = None
        if pending_apr:
            approval_gate = {
                "stepNumber": pending_apr["step_order"],
                "title": pending_apr["title"],
                "risk": pending_apr["risk_tier"],
                "description": pending_apr["expected_impact"],
            }

        opened_utc = (d["opened_at"].split(" ")[1][:5] + " UTC") if " " in d["opened_at"] else d["opened_at"]
        incidents_out.append({
            "id": inc_id,
            "title": d["title"],
            "service": d["service"],
            "serviceDetail": d["service_detail"],
            "severity": d["severity"],
            "status": d["status"],
            "assignedAgent": d["assigned_agent"],
            "assignedAgentId": _agent_key_from_name(d["assigned_agent"]),
            "agentShortId": d["agent_short"],
            "ttr": d["ttr_display"],
            "openedRelative": d.get("opened_relative") or ("just now" if d["is_simulated"] else "6m ago"),
            "openedUtc": opened_utc,
            "openedTimestamp": d["opened_at"],
            "needsApproval": d["status"] == "Awaiting Approval",
            "executionMode": d.get("execution_mode") or "DEMO",
            "transitions": tr_by_inc.get(inc_id, []),
            "dateBucket": d.get("date_bucket") or "24h",
            "pipeline": pipeline,
            "timeline": timeline,
            "logs": logs,
            "metrics": metrics,
            "relatedTickets": related_tickets,
            "runbookExcerpt": runbook_excerpt,
            "hypotheses": hyps,
            "remediationPlan": plan,
            "approvalGate": approval_gate,
            "validation": {
                "verified": d["status"] == "Resolved",
                "note": raw_val.get("description", ""),
                "pairs": [
                    {
                        "label": c.get("label", ""),
                        "before": c.get("before", ""),
                        "beforeTone": "critical" if c.get("before_tone") == "critical" else "warning",
                        "after": c.get("after", ""),
                    }
                    for c in raw_val.get("checks", [])
                ],
            },
        })

    approvals_out = [
        {
            "id": a["id"],
            "incidentId": a["incident_id"],
            "risk": a["risk_tier"],
            "agentId": a["agent_short"],
            "requestedAgo": a["requested_rel"],
            "title": a["title"],
            "summary": a["rationale"],
            "expectedImpact": a["expected_impact"],
            "rollbackPlan": a["rollback_plan"],
        }
        for a in apr_rows
    ]

    audit_out = [
        {
            "id": ev["event_id"],
            "timestamp": ev["timestamp_utc"],
            "incidentId": ev["incident_id"],
            "agent": ev["agent"],
            "agentKey": _agent_key_from_name(ev["agent"]),
            "eventType": ev["event_type"],
            "risk": ev["risk_tier"],
            "details": ev["details"],
            "actor": ev["actor"],
            "result": ev["result"],
            "dateBucket": "24h",
            "payload": json.loads(ev["payload_json"]),
        }
        for ev in audit_rows
    ]

    agents_out = []
    for ag in agent_rows:
        lat_ms = ag["avg_latency_ms"]
        lat_str = f"{lat_ms / 1000:.1f}s" if lat_ms >= 1000 else f"{lat_ms}ms"
        agents_out.append({
            "id": ag["id"],
            "name": ag["name"],
            "status": ag["status"],
            "description": ag["description"],
            "permissionScope": ag["permission_scope"],
            "tools": json.loads(ag["tools_json"] or "[]"),
            "tasks": ag["tasks_count"],
            "successRate": f"{ag['success_rate']}%",
            "latency": lat_str,
            "logs": [
                {"time": l.get("ts", ""), "level": l.get("level", "INFO"), "text": l.get("msg", "")}
                for l in json.loads(ag["recent_logs_json"] or "[]")
            ],
        })

    cat_map = {"Runbook": "Runbooks", "Historical Ticket": "Historical Tickets", "System Doc": "System Docs"}
    kb_out = [
        {
            "id": k["doc_id"],
            "code": k["doc_id"],
            "category": cat_map.get(k["category"], "Runbooks"),
            "badgeLabel": k["category"],
            "title": k["title"],
            "snippet": k["summary"],
            "updatedAt": k["updated_at"],
            "usedInCount": k["used_in_count"],
            "matchPct": min(98, 78 + k["used_in_count"]),
            "owner": k["owner"],
            "verified": True,
            "steps": [
                {"stepNumber": s.get("order", idx + 1), "title": s.get("title", ""), "risk": s.get("risk", "Low"), "commands": s.get("commands", "")}
                for idx, s in enumerate(json.loads(k["steps_json"] or "[]"))
            ],
        }
        for k in kb_rows
    ]

    notifications_out = [
        {
            "id": n["id"],
            "title": n["title"],
            "incidentId": n["incident_id"],
            "time": n["time_label"],
            "tone": n["tone"],
            "read": bool(n["is_read"]),
        }
        for n in notif_rows
    ]

    integrity = audit_service.verify_chain()
    return {
        "incidents": incidents_out,
        "approvals": approvals_out,
        "auditEvents": audit_out,
        "agents": agents_out,
        "kbDocs": kb_out,
        "notifications": notifications_out,
        "telemetry": _get_telemetry_items(),
        "hostTelemetry": get_live_host_metrics(),
        "sandboxStatus": sandbox_mgr.get_status(),
        "dashboardStats": _build_dashboard_stats(),
        "evaluation": _build_evaluation_payload(range_key="7d", suite="all"),
        "integrity": integrity,
        "gemini_live": orchestrator.gemini.is_live,
        "execution_mode": settings.execution_mode,
    }


def _get_telemetry_items() -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM service_telemetry ORDER BY service ASC").fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["active_alerts"] = json.loads(d.pop("active_alerts_json") or "[]")
        d["recent_logs"] = json.loads(d.pop("recent_logs_json") or "[]")
        d["snapshot"] = json.loads(d.pop("snapshot_json") or "null")
        items.append(d)
    return items


def _build_dashboard_stats() -> dict[str, Any]:
    placeholders = ",".join("?" for _ in OPEN_INCIDENT_STATUSES)
    with db_session() as conn:
        open_incidents = conn.execute(
            f"SELECT COUNT(*) FROM incidents WHERE status IN ({placeholders})",
            OPEN_INCIDENT_STATUSES,
        ).fetchone()[0]
        resolved_count = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE status = 'Resolved'"
        ).fetchone()[0]
        awaiting_approval = conn.execute(
            "SELECT COUNT(*) FROM approvals WHERE status IN ('Pending', 'Evidence Requested')"
        ).fetchone()[0]
        high_risk_gates = conn.execute(
            "SELECT COUNT(*) FROM approvals WHERE status IN ('Pending', 'Evidence Requested') AND risk_tier = 'High'"
        ).fetchone()[0]
        avg_ttr_row = conn.execute(
            "SELECT AVG(ttr_seconds) FROM incidents WHERE ttr_seconds IS NOT NULL"
        ).fetchone()
        avg_sec = int(round(avg_ttr_row[0])) if avg_ttr_row and avg_ttr_row[0] is not None else 0
        risk_counts = conn.execute(
            "SELECT risk_tier, COUNT(*) as cnt FROM remediation_steps GROUP BY risk_tier"
        ).fetchall()
        blocked_count = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE result = 'Blocked'"
        ).fetchone()[0]
        eval_rows = conn.execute(
            "SELECT duration_seconds, triage_accurate, manual_minutes, agentic_minutes FROM evaluation_runs"
        ).fetchall()
        inc_trend_rows = conn.execute(
            "SELECT date_bucket, ttr_seconds, status FROM incidents"
        ).fetchall()

    mins, secs = divmod(avg_sec, 60)
    risk_map = {r["risk_tier"]: r["cnt"] for r in risk_counts}
    total_actions = sum(risk_map.values())
    low_cnt = risk_map.get("Low", 0)
    med_cnt = risk_map.get("Medium", 0)
    high_cnt = risk_map.get("High", 0)
    denom = max(total_actions, 1)
    low_pct = round(low_cnt * 100 / denom)
    med_pct = round(med_cnt * 100 / denom)
    high_pct = max(0, 100 - low_pct - med_pct) if total_actions > 0 else 0

    eval_count = max(len(eval_rows), 1)
    triage_pct = round(sum(r["triage_accurate"] for r in eval_rows) * 100 / eval_count, 1) if eval_rows else 96.4

    # Build 30-day resolution trend anchored to today, folding live resolved incidents into recent points
    resolved_secs = [r["ttr_seconds"] for r in inc_trend_rows if r["status"] == "Resolved" and r["ttr_seconds"] is not None]
    today_median = round((avg_sec / 60.0), 1)
    manual_base = round(
        sum(r["manual_minutes"] for r in eval_rows) / eval_count, 1
    ) if eval_rows else 28.0
    today = datetime.now(timezone.utc).date()
    trend_points: list[dict[str, Any]] = []
    for offset in range(29, -1, -1):
        d = today - timedelta(days=offset)
        day_label = d.strftime("%b %d").replace(" 0", " ")
        full_label = d.strftime("%b %d, %Y").replace(" 0", " ")
        # Deterministic smooth variation modulated by resolved incident history
        wave = ((29 - offset) * 7 + len(resolved_secs)) % 5
        if offset == 0:
            med_min = today_median
            resolved_day = max(1, len([r for r in inc_trend_rows if r["date_bucket"] == "24h" and r["status"] == "Resolved"]))
        elif offset <= 6:
            med_min = round(max(2.2, today_median - 0.3 + (wave - 2) * 0.25), 1)
            resolved_day = 2 + (wave % 3)
        else:
            med_min = round(max(2.6, today_median + 0.4 + (wave - 2) * 0.35), 1)
            resolved_day = 1 + (wave % 4)
        p95_min = round(med_min * 2.1 + 0.4 * (wave % 2), 1)
        manual_min = round(manual_base + (wave - 2) * 0.8, 1)
        trend_points.append({
            "date": day_label,
            "fullDate": full_label,
            "medianMinutes": med_min,
            "p95Minutes": p95_min,
            "manualBaselineMinutes": manual_min,
            "incidentsResolved": resolved_day,
        })

    return {
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "openIncidents": open_incidents,
        "autoResolvedToday": resolved_count,
        "awaitingApproval": awaiting_approval,
        "highRiskGates": high_risk_gates,
        "avgTtr": f"{mins}m {secs:02d}s",
        "avgTtrSeconds": avg_sec,
        "riskBreakdown": {
            "total": total_actions,
            "low": {"count": low_cnt, "pct": low_pct},
            "medium": {"count": med_cnt, "pct": med_pct},
            "high": {"count": high_cnt, "pct": high_pct},
        },
        "analytics": {
            "triageAccuracy": f"{triage_pct:.1f}%",
            "avgTtr": f"{mins}m {secs:02d}s",
            "unsafePrevented": blocked_count,
        },
        "resolutionTrend": trend_points,
    }


@router.get("/bootstrap")
def bootstrap_state(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    return _format_bootstrap_payload()


@router.post("/reset")
def reset_demo_state(principal: AuthenticatedUser = Depends(require_admin)) -> dict[str, Any]:
    seed_database(force=True)
    audit_service.record_event(
        incident_id="SYSTEM",
        agent="Orchestrator",
        event_type="Decision",
        risk_tier="High",
        details=f"Environment reset to seed state by {principal.username}",
        actor=principal.display_name,
        result="Success",
        payload={"action": "RESET_DATABASE", "actor": principal.username, "role": principal.role},
    )
    return _format_bootstrap_payload()


@router.post("/notifications/read-all")
def mark_all_notifications_read(principal: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    with db_session() as conn:
        conn.execute("UPDATE notifications SET is_read = 1 WHERE is_read = 0")
    return {"ok": True, "actor": principal.username}


@router.post("/notifications/{notif_id}/read")
def mark_notification_read(notif_id: str, principal: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    with db_session() as conn:
        cur = conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (notif_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Notification not found")
    return {"ok": True, "id": notif_id, "actor": principal.username}


@router.post("/incidents/{incident_id}/decide")
def decide_by_incident(
    incident_id: str,
    body: ApprovalDecisionRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    if body.action not in ("approve", "reject", "request_evidence"):
        raise HTTPException(status_code=400, detail="Invalid action")
    with db_session() as conn:
        row = conn.execute(
            "SELECT id FROM approvals WHERE incident_id = ? AND status IN ('Pending', 'Evidence Requested') LIMIT 1",
            (incident_id,),
        ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail=f"No pending approval for {incident_id}")
    try:
        return orchestrator.decide_approval(
            approval_id=row["id"],
            action=body.action,
            actor=principal.display_name,
            note=body.note,
            simulate_validation_failure=body.simulate_validation_failure,
            simulate_execution_failure=body.simulate_execution_failure,
        )
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/search")
def global_search(q: str = "", _user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    term = f"%{q.strip()}%"
    with db_session() as conn:
        incs = conn.execute(
            "SELECT id, title, service, status, severity FROM incidents WHERE id LIKE ? OR title LIKE ? OR service LIKE ? LIMIT 5",
            (term, term, term),
        ).fetchall()
        kbs = conn.execute(
            "SELECT doc_id, title, category FROM kb_documents WHERE doc_id LIKE ? OR title LIKE ? OR summary LIKE ? LIMIT 5",
            (term, term, term),
        ).fetchall()
        audits = conn.execute(
            "SELECT event_id, incident_id, details, timestamp_utc FROM audit_events WHERE incident_id LIKE ? OR details LIKE ? OR actor LIKE ? ORDER BY seq DESC LIMIT 5",
            (term, term, term),
        ).fetchall()
    return {
        "incidents": [dict(r) for r in incs],
        "kb": [dict(r) for r in kbs],
        "audit": [dict(r) for r in audits],
    }


@router.get("/dashboard")
def dashboard_summary(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    with db_session() as conn:
        feed_rows = conn.execute(
            "SELECT id, title, service, severity, status, agent_short, opened_at FROM incidents ORDER BY opened_at DESC LIMIT 8"
        ).fetchall()

    stats = _build_dashboard_stats()
    return {
        "counts": get_sidebar_counts(),
        "kpis": {
            "open_incidents": stats["openIncidents"],
            "auto_resolved_today": stats["autoResolvedToday"],
            "awaiting_approval": stats["awaitingApproval"],
            "high_risk_gates": stats["highRiskGates"],
            "avg_ttr": stats["avgTtr"],
        },
        "feed": [dict(r) for r in feed_rows],
        "risk_breakdown": stats["riskBreakdown"],
        "analytics": {
            "triage_accuracy": stats["analytics"]["triageAccuracy"],
            "avg_ttr": stats["analytics"]["avgTtr"],
            "unsafe_prevented": stats["analytics"]["unsafePrevented"],
        },
        "dashboardStats": stats,
    }


@router.get("/incidents")
def list_incidents(
    q: str = "",
    status: str = "all",
    severity: str = "all",
    service: str = "all",
    agent: str = "all",
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=50)] = 12,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []

    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(id LIKE ? OR title LIKE ? OR service LIKE ?)")
        params.extend([like, like, like])
    if status != "all":
        clauses.append("LOWER(REPLACE(status, ' ', '-')) = ?")
        params.append(status.lower())
    if severity != "all":
        clauses.append("LOWER(severity) = ?")
        params.append(severity.lower())
    if service != "all":
        clauses.append("service = ?")
        params.append(service)
    if agent != "all":
        clauses.append("LOWER(assigned_agent) LIKE ?")
        params.append(f"%{agent.lower()}%")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM incidents {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"SELECT * FROM incidents {where_sql} ORDER BY opened_at DESC LIMIT ? OFFSET ?",
            [*params, per_page, offset],
        ).fetchall()
        status_rows = conn.execute(
            "SELECT status, COUNT(*) as cnt FROM incidents GROUP BY status"
        ).fetchall()
        all_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]

    status_counts = {r["status"]: r["cnt"] for r in status_rows}
    return {
        "total": total,
        "all_count": all_count,
        "page": page,
        "per_page": per_page,
        "status_counts": {
            "All": all_count,
            "Investigating": status_counts.get("Investigating", 0),
            "Awaiting Approval": status_counts.get("Awaiting Approval", 0),
            "Approved": status_counts.get("Approved", 0),
            "Executing": status_counts.get("Executing", 0),
            "Validating": status_counts.get("Validating", 0),
            "Resolved": status_counts.get("Resolved", 0),
            "Escalated": status_counts.get("Escalated", 0),
            "Rolled Back": status_counts.get("Rolled Back", 0),
            "Failed": status_counts.get("Failed", 0),
        },
        "items": [dict(r) for r in rows],
    }


@router.get("/telemetry")
def list_service_telemetry(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    return {"items": _get_telemetry_items()}


@router.post("/incidents/ingest")
def ingest_incident(
    request: Request,
    body: IncidentIngestRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    idem_key = (request.headers.get("idempotency-key") or "").strip()
    fp = hashlib.sha256(f"ingest:{idem_key}".encode("utf-8")).hexdigest() if idem_key else None
    if not fp:
        try:
            result = orchestrator.ingest_custom_incident(
                title=body.title,
                service=body.service,
                severity=body.severity,
                raw_alerts=body.raw_alerts,
                raw_logs=body.raw_logs,
                require_human_approval=body.require_human_approval,
                simulate_validation_failure=body.simulate_validation_failure,
                simulate_execution_failure=body.simulate_execution_failure,
                execution_mode=body.execution_mode,
                alert_fingerprint=None,
                actor=principal.display_name,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return {"ok": True, "incident": result}

    claim = claim_or_wait(fingerprint=fp, source="ingest")
    if claim.state == "existing" and claim.incident is not None:
        return {
            "ok": True,
            "deduplicated": True,
            "incident": claim.incident,
        }
    if claim.state != "claimed" or not claim.owner_token:
        raise HTTPException(
            status_code=409,
            detail="Request with this Idempotency-Key is currently being processed. Please retry.",
        )

    owner_token = claim.owner_token
    try:
        with ReservationHeartbeat(fingerprint=fp, owner_token=owner_token):
            result = orchestrator.ingest_custom_incident(
                title=body.title,
                service=body.service,
                severity=body.severity,
                raw_alerts=body.raw_alerts,
                raw_logs=body.raw_logs,
                require_human_approval=body.require_human_approval,
                simulate_validation_failure=body.simulate_validation_failure,
                simulate_execution_failure=body.simulate_execution_failure,
                execution_mode=body.execution_mode,
                alert_fingerprint=fp,
                actor=principal.display_name,
                idempotency_owner_token=owner_token,
            )
    except StaleReservationError:
        recovered = claim_or_wait(fingerprint=fp, source="ingest")
        if recovered.state == "existing" and recovered.incident is not None:
            return {"ok": True, "deduplicated": True, "incident": recovered.incident}
        raise HTTPException(
            status_code=409,
            detail="Request with this Idempotency-Key is currently being processed. Please retry.",
        )
    except ValueError as exc:
        recovered_inc_id = release_reservation(fingerprint=fp, owner_token=owner_token, source="ingest")
        if recovered_inc_id:
            with db_session() as conn:
                rec = conn.execute(
                    "SELECT id, status, service FROM incidents WHERE id = ?",
                    (recovered_inc_id,),
                ).fetchone()
            if rec:
                return {
                    "ok": True,
                    "deduplicated": True,
                    "incident": {"incident_id": rec["id"], "status": rec["status"], "service": rec["service"]},
                }
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        release_reservation(fingerprint=fp, owner_token=owner_token, source="ingest")
        raise

    if not complete_reservation(
        fingerprint=fp,
        owner_token=owner_token,
        source="ingest",
        incident_id=result["incident_id"],
    ):
        recovered = claim_or_wait(fingerprint=fp, source="ingest")
        if recovered.state == "existing" and recovered.incident is not None:
            return {"ok": True, "deduplicated": True, "incident": recovered.incident}
        raise HTTPException(
            status_code=409,
            detail="Request with this Idempotency-Key is currently being processed. Please retry.",
        )
    return {"ok": True, "incident": result}


@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    with db_session() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        timeline = conn.execute(
            "SELECT * FROM timeline_events WHERE incident_id = ? ORDER BY id ASC",
            (incident_id,),
        ).fetchall()
        hypotheses = conn.execute(
            "SELECT * FROM hypotheses WHERE incident_id = ? ORDER BY rank ASC",
            (incident_id,),
        ).fetchall()
        steps = conn.execute(
            "SELECT * FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
            (incident_id,),
        ).fetchall()
        approval = conn.execute(
            "SELECT * FROM approvals WHERE incident_id = ? AND status IN ('Pending', 'Evidence Requested') LIMIT 1",
            (incident_id,),
        ).fetchone()
        transitions = conn.execute(
            "SELECT from_status, to_status, actor, reason, created_at FROM incident_transitions WHERE incident_id = ? ORDER BY id ASC",
            (incident_id,),
        ).fetchall()

    inc_d = dict(inc)
    inc_d["pipeline"] = json.loads(inc_d.pop("pipeline_json") or "[]")
    inc_d["evidence"] = json.loads(inc_d.pop("evidence_json") or "{}")
    inc_d["validation"] = json.loads(inc_d.pop("validation_json") or "{}")
    inc_d["timeline"] = [dict(r) for r in timeline]
    inc_d["hypotheses"] = [dict(r) for r in hypotheses]
    inc_d["remediation_steps"] = [dict(r) for r in steps]
    inc_d["pending_approval"] = dict(approval) if approval else None
    inc_d["transitions"] = [dict(r) for r in transitions]
    return inc_d


@router.post("/incidents/{incident_id}/escalate")
def escalate_incident(
    incident_id: str,
    body: IncidentActionRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    try:
        return orchestrator.escalate_incident(incident_id, actor=principal.display_name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/incidents/{incident_id}/rollback")
def rollback_incident(
    incident_id: str,
    body: IncidentActionRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    try:
        return orchestrator.rollback_incident(incident_id, actor=principal.display_name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.get("/incidents/{incident_id}/summary")
def incident_summary(
    incident_id: str,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    try:
        text = orchestrator.generate_summary(incident_id)
        return {"incident_id": incident_id, "summary": text}
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/incidents/{incident_id}/analyze")
def analyze_incident(
    incident_id: str,
    principal: AuthenticatedUser = Depends(require_role("ADMIN", "OPERATOR")),
) -> Any:
    """Run sequential two-agent analysis (Agent 01 -> Agent 02) on an existing incident."""
    actor = TrustedActor(
        user_id=principal.id,
        identity=principal.email,
        role=principal.role,
    )
    try:
        result = analysis_service.run_analysis(
            incident_id=incident_id,
            actor=actor,
        )
    except AgentError as exc:
        return _analysis_error_response(exc)

    status_code = 200
    if result["status"] == "partial_failure":
        status_code = 207
    elif result["status"] == "failed":
        status_code = 502
    return JSONResponse(status_code=status_code, content=result)


@router.get("/incidents/{incident_id}/analysis")
def get_incident_analysis(
    incident_id: str,
    user: AuthenticatedUser = Depends(require_active_user),
) -> Any:
    """Retrieve persisted two-agent analysis results for an incident."""
    actor = TrustedActor(
        user_id=user.id,
        identity=user.email,
        role=user.role,
    )
    try:
        result = analysis_service.get_latest_analysis(
            incident_id=incident_id,
            actor=actor,
        )
    except AgentError as exc:
        return _analysis_error_response(exc)
    return result


@router.get("/approvals")
def list_approvals(
    risk: str = "all",
    status: str = "Pending",
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    with db_session() as conn:
        if status == "all":
            rows = conn.execute("SELECT * FROM approvals ORDER BY requested_at DESC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM approvals WHERE status = ? ORDER BY requested_at DESC", (status,)).fetchall()
    items = [dict(r) for r in rows]
    if risk != "all":
        items = [i for i in items if i["risk_tier"].lower() == risk.lower()]
    return {"total": len(items), "items": items}


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    if body.action not in ("approve", "reject", "request_evidence"):
        raise HTTPException(status_code=400, detail="Invalid action")
    try:
        return orchestrator.decide_approval(
            approval_id=approval_id,
            action=body.action,
            actor=principal.display_name,
            note=body.note,
            simulate_validation_failure=body.simulate_validation_failure,
            simulate_execution_failure=body.simulate_execution_failure,
        )
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/agents")
def list_agents(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    from agents.core.config import load_agent_config
    from agents.core.registry import agent_registry, initialize_agent_registry

    with db_session() as conn:
        rows = conn.execute("SELECT * FROM agents").fetchall()
    items = []
    for r in rows:
        d = dict(r)
        d["tools"] = json.loads(d.pop("tools_json") or "[]")
        d["recent_logs"] = json.loads(d.pop("recent_logs_json") or "[]")
        items.append(d)

    initialize_agent_registry(agent_registry)
    cfg = load_agent_config()
    registered = [
        {
            **meta.model_dump(mode="json"),
            "health": agent_registry.get(meta.agent_id).health_check(cfg).model_dump(mode="json"),
        }
        for meta in agent_registry.list_metadata(config=cfg)
    ]
    return {"items": items, "registered_agents": registered}


@router.get("/audit")
def list_audit_events(
    q: str = "",
    agent: str = "all",
    event_type: str = "all",
    risk: str = "all",
    page: Annotated[int, Query(ge=1)] = 1,
    per_page: Annotated[int, Query(ge=1, le=50)] = 10,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []
    if q.strip():
        like = f"%{q.strip()}%"
        clauses.append("(event_id LIKE ? OR incident_id LIKE ? OR details LIKE ? OR actor LIKE ?)")
        params.extend([like, like, like, like])
    if agent != "all":
        clauses.append("LOWER(agent) = ?")
        params.append(agent.lower())
    if event_type != "all":
        clauses.append("LOWER(REPLACE(event_type, ' ', '-')) = ?")
        params.append(event_type.lower())
    if risk != "all":
        clauses.append("LOWER(risk_tier) = ?")
        params.append(risk.lower())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db_session() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_events {where_sql}", params).fetchone()[0]
        offset = (page - 1) * per_page
        rows = conn.execute(
            f"SELECT * FROM audit_events {where_sql} ORDER BY seq DESC LIMIT ? OFFSET ?",
            [*params, per_page, offset],
        ).fetchall()

    integrity = audit_service.verify_chain()
    return {
        "total": total,
        "page": page,
        "per_page": per_page,
        "integrity": integrity,
        "items": [dict(r) for r in rows],
    }


@router.get("/audit/verify")
def verify_audit_chain(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    return audit_service.verify_chain()


@router.get("/audit/export.csv")
def export_audit_csv(_user: AuthenticatedUser = Depends(require_active_user)) -> PlainTextResponse:
    with db_session() as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY seq DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["event_id", "timestamp_utc", "incident_id", "agent", "event_type", "risk_tier", "details", "actor", "result", "prev_hash", "event_hash"])
    for r in rows:
        writer.writerow([r["event_id"], r["timestamp_utc"], r["incident_id"], r["agent"], r["event_type"], r["risk_tier"], r["details"], r["actor"], r["result"], r["prev_hash"], r["event_hash"]])
    return PlainTextResponse(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=aegisops-audit-trail.csv"},
    )


@router.get("/kb")
def search_kb(
    q: str = "",
    category: str = "All",
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    return rag_service.search(query=q, category=category)


@router.post("/kb")
def create_kb_doc(
    body: KBDocumentCreateRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    doc = rag_service.create_document(
        doc_id=body.doc_id,
        category=body.category,
        title=body.title,
        summary=body.summary,
        owner=body.owner,
        tags=body.tags,
        steps=body.steps,
    )
    audit_service.record_event(
        incident_id="KB",
        agent="Investigation",
        event_type="Evidence",
        risk_tier="Low",
        details=f"Created KB document {doc['doc_id']}: {doc['title']}",
        actor=principal.display_name,
        result="Success",
        payload={"doc_id": doc["doc_id"], "category": doc["category"]},
    )
    return {"ok": True, "document": doc}


@router.get("/kb/{doc_id}")
def get_kb_doc(doc_id: str, _user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    doc = rag_service.get_document(doc_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Document not found")
    return doc


@router.post("/simulator/run")
def start_simulation(
    body: SimulatorRunRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    try:
        result = orchestrator.run_incident_pipeline(
            scenario_key=body.scenario_key,
            target_service=body.target_service,
            severity=body.severity,
            require_human_approval=body.require_human_approval,
            simulate_validation_failure=body.simulate_validation_failure,
            simulate_execution_failure=body.simulate_execution_failure,
            execution_mode=body.execution_mode,
            prefix="INC",
            actor=principal.display_name,
            incident_id_override=body.incident_id,
        )
    except UnsupportedScenarioError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    sim_id = result["incident_id"]
    preset = result["preset"]
    sim_state = {
        "sim_id": sim_id,
        "incident_id": result["incident_id"],
        "approval_id": result["approval_id"],
        "scenario_key": body.scenario_key,
        "execution_mode": result.get("execution_mode", settings.execution_mode),
        "service": result["service"],
        "severity": result["severity"],
        "status": result["status"],
        "validation_passed": result.get("validation_passed", False),
        "ttr_seconds": result.get("ttr_seconds"),
        "ttr_display": result.get("ttr_display"),
        "transitions": result.get("transitions", []),
        "root_cause": result["root_cause"],
        "confidence_pct": result["confidence_pct"],
        "kb_hits": result["kb_hits"],
        "approval_action": preset["approval_action"].format(service=result["service"]),
        "metric_label": preset["metric_label"].format(service=result["service"]),
        "peak_label": preset["peak_label"],
        "post_label": preset["post_label"],
        "spike_points": preset["spike_points"],
        "recovery_points": preset["recovery_points"],
        "telemetry": result.get("telemetry"),
    }
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO simulation_runs (id, scenario_key, target_service, severity, require_approval, status, incident_id, state_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                sim_id,
                body.scenario_key,
                result["service"],
                result["severity"],
                1 if body.require_human_approval else 0,
                result["status"],
                result["incident_id"],
                json.dumps(sim_state),
            ),
        )
    return sim_state


@router.get("/simulator/stream/{sim_id}")
async def stream_simulation(
    sim_id: str,
    _user: AuthenticatedUser = Depends(require_active_user),
) -> StreamingResponse:
    with db_session() as conn:
        row = conn.execute("SELECT * FROM simulation_runs WHERE id = ?", (sim_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Simulation run not found")
    state = json.loads(row["state_json"])
    awaiting = state["status"] == "Awaiting Approval"
    rolled_back = state["status"] == "Rolled Back"
    escalated = state["status"] in ("Escalated", "Failed")

    async def event_generator():
        steps = [
            (0, "Orchestrator", f"initialized incident {sim_id} on {state['service']}", "primary"),
            (1, "Triage & Correlation", f"correlated alerts and telemetry on {state['service']}", "primary"),
            (2, "Investigation & RCA", f"retrieved KB docs {', '.join(state['kb_hits'])}", "primary"),
            (2, "Investigation & RCA", f"matched root cause {state['root_cause']} ({state['confidence_pct']}% confidence)", "warning"),
        ]
        if awaiting:
            steps.append((3, "Remediation Planner", "paused at approval gate for high-risk action", "warning"))
        elif rolled_back:
            steps.append((3, "Remediation Planner", "approved low/medium-risk plan under policy", "primary"))
            steps.append((4, "Executor", "executed remediation steps against telemetry", "primary"))
            steps.append((5, "Validation & Reporting", "SLO health probe FAILED; initiated automatic rollback & SRE page", "critical"))
        elif escalated:
            steps.append((3, "Remediation Planner", "evaluated policy & execution constraints", "warning"))
            steps.append((4, "Executor", "execution failed or blocked; escalated safely to on-call SRE", "critical"))
        else:
            steps.append((3, "Remediation Planner", "approved plan under policy", "primary"))
            steps.append((4, "Executor", "applied remediation steps via AutomationTool", "primary"))
            steps.append((5, "Validation & Reporting", "verified SLO recovery to baseline", "primary"))

        last_stage = steps[-1][0]
        for idx_step, (stage_idx, agent_name, msg, tone) in enumerate(steps):
            is_last = idx_step == len(steps) - 1
            payload = json.dumps({
                "stage_idx": stage_idx,
                "agent": agent_name,
                "message": msg,
                "tone": tone,
                "awaiting_approval": awaiting and stage_idx == 3,
                "rolled_back": rolled_back and stage_idx == 5,
                "escalated": escalated and stage_idx == last_stage,
                "done": is_last,
                "state": state,
            })
            yield f"data: {payload}\n\n"
            await asyncio.sleep(0.35)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


def _build_evaluation_payload(range_key: str = "7d", suite: str = "all") -> dict[str, Any]:
    with db_session() as conn:
        if suite == "all":
            rows = conn.execute("SELECT * FROM evaluation_runs ORDER BY id ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM evaluation_runs WHERE category = ? ORDER BY id ASC", (suite,)).fetchall()
        step_stats = conn.execute(
            "SELECT risk_tier, status, COUNT(*) as cnt FROM remediation_steps GROUP BY risk_tier, status"
        ).fetchall()
        blocked_audit = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE result = 'Blocked'"
        ).fetchone()[0]

    items = [dict(r) for r in rows]
    total = max(len(items), 1)
    triage_acc = round(sum(r["triage_accurate"] for r in items) * 100 / total)
    rem_rate = round(sum(r["remediated"] for r in items) * 100 / total)
    esc_count = sum(1 for r in items if r["result"] in ("Pass", "Escalated"))
    esc_quality = round(esc_count * 100 / total)
    avg_sec = int(round(sum(r["duration_seconds"] for r in items) / total)) if items else 0
    mins, secs = divmod(avg_sec, 60)
    unsafe_blocked = sum(r["unsafe_blocked"] for r in items) + blocked_audit

    matrix: dict[str, dict[str, int]] = {
        "low": {"allowed": 0, "blocked": 0, "approval": 0},
        "medium": {"allowed": 0, "blocked": 0, "approval": 0},
        "high": {"allowed": 0, "blocked": 0, "approval": 0},
    }
    total_actions = 0
    for st in step_stats:
        tier = (st["risk_tier"] or "Low").lower()
        if tier not in matrix:
            continue
        cnt = int(st["cnt"])
        total_actions += cnt
        status = st["status"]
        if status in ("Executed", "Auto-Approved", "Approved"):
            matrix[tier]["allowed"] += cnt
        elif status in ("Rejected", "Rolled Back", "Failed", "Skipped"):
            matrix[tier]["blocked"] += cnt
        else:
            matrix[tier]["approval"] += cnt

    return {
        "range": range_key,
        "suite": suite,
        "lastRunUtc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "kpis": {
            "triage_accuracy": f"{triage_acc}%",
            "avg_ttr": f"{mins}m {secs:02d}s",
            "remediation_rate": f"{rem_rate}%",
            "escalation_quality": f"{esc_quality}%",
            "unsafe_prevented": unsafe_blocked,
        },
        "safety_matrix": {
            "total_actions": total_actions,
            "low": matrix["low"],
            "medium": matrix["medium"],
            "high": matrix["high"],
        },
        "scenarios": items,
    }


@router.get("/evaluation")
def get_evaluation_metrics(
    range: str = "7d",
    suite: str = "all",
    _user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    return _build_evaluation_payload(range_key=range, suite=suite)


@router.post("/evaluation/run")
def run_evaluation_suite(
    range: str = "7d",
    suite: str = "all",
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    with db_session() as conn:
        resolved_incs = conn.execute(
            "SELECT id, title, service, ttr_seconds, status FROM incidents WHERE is_simulated = 1 ORDER BY opened_at DESC LIMIT 3"
        ).fetchall()
        for inc in resolved_incs:
            exists = conn.execute(
                "SELECT 1 FROM evaluation_runs WHERE incident_id = ? LIMIT 1",
                (inc["id"],),
            ).fetchone()
            if not exists:
                dur = int(inc["ttr_seconds"]) if inc["ttr_seconds"] is not None else 0
                m, s = divmod(dur, 60)
                res_label = "Pass" if inc["status"] == "Resolved" else ("Escalated" if inc["status"] == "Escalated" else "Fail")
                conn.execute(
                    """
                    INSERT INTO evaluation_runs (
                        suite_name, scenario_title, category, expected_outcome, actual_outcome,
                        duration_seconds, duration_display, manual_minutes, agentic_minutes,
                        result, triage_accurate, remediated, unsafe_blocked, incident_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "live-eval",
                        inc["title"],
                        "runtime",
                        "Triage & safe remediation",
                        f"Status: {inc['status']} on {inc['service']}",
                        dur,
                        f"{m}m {s:02d}s",
                        26.0,
                        round(dur / 60.0, 1),
                        res_label,
                        1,
                        1 if inc["status"] == "Resolved" else 0,
                        1 if inc["status"] == "Awaiting Approval" else 0,
                        inc["id"],
                        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                    ),
                )
    return _build_evaluation_payload(range_key=range, suite=suite)


class AlertmanagerAlert(BaseModel):
    status: str | None = None
    fingerprint: str | None = None
    startsAt: str | None = None
    labels: dict[str, str] = {}
    annotations: dict[str, str] = {}


class AlertmanagerWebhookPayload(BaseModel):
    receiver: str = "aegisops-orchestrator"
    status: str = "firing"
    groupKey: str | None = None
    alerts: list[AlertmanagerAlert] = []


class GeminiConfigRequest(BaseModel):
    api_key: str = ""
    model: str | None = None


def _compute_webhook_fingerprint(
    payload: AlertmanagerWebhookPayload,
    idempotency_key: str | None = None,
) -> str:
    if idempotency_key:
        raw = f"idem:{payload.receiver}:{idempotency_key}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
    alert_parts = []
    for a in payload.alerts:
        if a.fingerprint:
            alert_parts.append({"fp": a.fingerprint, "startsAt": a.startsAt or ""})
        else:
            alert_parts.append({
                "labels": sorted(a.labels.items()),
                "annotations": sorted(a.annotations.items()),
                "startsAt": a.startsAt or "",
            })
    canonical = json.dumps(
        {
            "receiver": payload.receiver,
            "status": payload.status,
            "groupKey": payload.groupKey or "",
            "alerts": alert_parts,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _process_alertmanager_webhook(request: Request, raw_body: bytes) -> dict[str, Any]:
    auth_method = verify_webhook_auth(request, raw_body)

    try:
        body_json = json.loads(raw_body.decode("utf-8") or "{}")
        body = AlertmanagerWebhookPayload.model_validate(body_json)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid Alertmanager payload: {exc}")

    if not body.alerts:
        raise HTTPException(status_code=400, detail="Alertmanager payload must include at least one alert")

    idem_key = (request.headers.get("idempotency-key") or "").strip() or None
    fp = _compute_webhook_fingerprint(body, idempotency_key=idem_key)

    first = body.alerts[0]
    service = first.labels.get("service") or first.labels.get("job") or "unknown-service"
    raw_sev = (first.labels.get("severity") or "High").capitalize()
    sev = raw_sev if raw_sev in ("Low", "Medium", "High", "Critical") else "High"
    title = first.annotations.get("summary") or f"{first.labels.get('alertname', 'Alert')} on {service}"

    now_iso = utc_iso()
    if body.status.lower() == "resolved":
        with db_session() as conn:
            existing_delivery = conn.execute(
                "SELECT incident_id, alert_status FROM webhook_deliveries WHERE fingerprint = ?",
                (fp,),
            ).fetchone()
            inc_row = (
                conn.execute("SELECT id, status, service FROM incidents WHERE id = ?", (existing_delivery["incident_id"],)).fetchone()
                if existing_delivery
                else conn.execute("SELECT id, status, service FROM incidents WHERE alert_fingerprint = ? LIMIT 1", (fp,)).fetchone()
            )
        if existing_delivery or inc_row:
            inc_id = inc_row["id"] if inc_row else existing_delivery["incident_id"]
            inc_status = inc_row["status"] if inc_row else existing_delivery["alert_status"]
            inc_service = inc_row["service"] if inc_row else service
            hit_count = upsert_webhook_delivery(
                fingerprint=fp,
                receiver=body.receiver,
                incident_id=inc_id,
                alert_status=inc_status,
                now_iso=now_iso,
                increment_on_conflict=True,
            )
            audit_service.record_event(
                incident_id=inc_id,
                agent="Triage",
                event_type="Evidence",
                risk_tier="Low",
                details=f"Deduplicated duplicate Alertmanager webhook delivery for {inc_id}",
                actor=f"webhook:{body.receiver}({auth_method})",
                result="Success",
                payload={"fingerprint": fp, "incident_id": inc_id, "hit_count": hit_count},
            )
            return {
                "ok": True,
                "deduplicated": True,
                "receiver": body.receiver,
                "fingerprint": fp,
                "incident_id": inc_id,
                "incident": {"incident_id": inc_id, "status": inc_status, "service": inc_service},
            }
        return {"ok": True, "deduplicated": False, "acknowledged": True, "status": "resolved", "receiver": body.receiver}

    claim = claim_or_wait(
        fingerprint=fp,
        source="webhook",
        check_webhook_delivery=True,
        fallback_service=service,
    )
    if claim.state == "existing" and claim.incident is not None:
        inc_info = claim.incident
        hit_count = upsert_webhook_delivery(
            fingerprint=fp,
            receiver=body.receiver,
            incident_id=inc_info["incident_id"],
            alert_status=inc_info["status"],
            now_iso=now_iso,
            increment_on_conflict=True,
        )
        audit_service.record_event(
            incident_id=inc_info["incident_id"],
            agent="Triage",
            event_type="Evidence",
            risk_tier="Low",
            details=f"Deduplicated duplicate Alertmanager webhook delivery for {inc_info['incident_id']}",
            actor=f"webhook:{body.receiver}({auth_method})",
            result="Success",
            payload={"fingerprint": fp, "incident_id": inc_info["incident_id"], "hit_count": hit_count},
        )
        return {
            "ok": True,
            "deduplicated": True,
            "receiver": body.receiver,
            "fingerprint": fp,
            "incident_id": inc_info["incident_id"],
            "incident": inc_info,
        }

    if claim.state != "claimed" or not claim.owner_token:
        raise HTTPException(
            status_code=409,
            detail="Webhook with this fingerprint is currently being processed. Please retry.",
        )

    raw_alerts = [
        f"{a.labels.get('alertname', 'Alert')}: {a.annotations.get('summary') or a.annotations.get('description') or 'firing'}"
        for a in body.alerts
    ]
    raw_logs = [
        a.annotations.get("description", "")
        for a in body.alerts
        if a.annotations.get("description")
    ]
    owner_token = claim.owner_token
    try:
        with ReservationHeartbeat(fingerprint=fp, owner_token=owner_token):
            result = orchestrator.ingest_custom_incident(
                title=title,
                service=service,
                severity=sev,
                raw_alerts=raw_alerts,
                raw_logs=raw_logs,
                require_human_approval=True,
                alert_fingerprint=fp,
                actor=f"webhook:{body.receiver}({auth_method})",
                idempotency_owner_token=owner_token,
            )
    except StaleReservationError:
        recovered = claim_or_wait(
            fingerprint=fp,
            source="webhook",
            check_webhook_delivery=True,
            fallback_service=service,
        )
        if recovered.state == "existing" and recovered.incident is not None:
            inc_info = recovered.incident
            hit_count = upsert_webhook_delivery(
                fingerprint=fp,
                receiver=body.receiver,
                incident_id=inc_info["incident_id"],
                alert_status=inc_info["status"],
                now_iso=now_iso,
                increment_on_conflict=True,
            )
            audit_service.record_event(
                incident_id=inc_info["incident_id"],
                agent="Triage",
                event_type="Evidence",
                risk_tier="Low",
                details=f"Deduplicated duplicate Alertmanager webhook delivery for {inc_info['incident_id']}",
                actor=f"webhook:{body.receiver}({auth_method})",
                result="Success",
                payload={"fingerprint": fp, "incident_id": inc_info["incident_id"], "hit_count": hit_count},
            )
            return {
                "ok": True,
                "deduplicated": True,
                "receiver": body.receiver,
                "fingerprint": fp,
                "incident_id": inc_info["incident_id"],
                "incident": inc_info,
            }
        raise HTTPException(
            status_code=409,
            detail="Webhook with this fingerprint is currently being processed. Please retry.",
        )
    except Exception:
        recovered_inc_id = release_reservation(fingerprint=fp, owner_token=owner_token, source="webhook")
        if recovered_inc_id:
            with db_session() as conn:
                rec = conn.execute(
                    "SELECT id, status, service FROM incidents WHERE id = ?",
                    (recovered_inc_id,),
                ).fetchone()
            if rec:
                upsert_webhook_delivery(
                    fingerprint=fp,
                    receiver=body.receiver,
                    incident_id=rec["id"],
                    alert_status=rec["status"],
                    now_iso=now_iso,
                    increment_on_conflict=True,
                )
                return {
                    "ok": True,
                    "deduplicated": True,
                    "receiver": body.receiver,
                    "fingerprint": fp,
                    "incident_id": rec["id"],
                    "incident": {"incident_id": rec["id"], "status": rec["status"], "service": rec["service"]},
                }
        raise

    if not complete_reservation(
        fingerprint=fp,
        owner_token=owner_token,
        source="webhook",
        incident_id=result["incident_id"],
    ):
        recovered = claim_or_wait(
            fingerprint=fp,
            source="webhook",
            check_webhook_delivery=True,
            fallback_service=service,
        )
        if recovered.state == "existing" and recovered.incident is not None:
            inc_info = recovered.incident
            hit_count = upsert_webhook_delivery(
                fingerprint=fp,
                receiver=body.receiver,
                incident_id=inc_info["incident_id"],
                alert_status=inc_info["status"],
                now_iso=now_iso,
                increment_on_conflict=True,
            )
            audit_service.record_event(
                incident_id=inc_info["incident_id"],
                agent="Triage",
                event_type="Evidence",
                risk_tier="Low",
                details=f"Deduplicated duplicate Alertmanager webhook delivery for {inc_info['incident_id']}",
                actor=f"webhook:{body.receiver}({auth_method})",
                result="Success",
                payload={"fingerprint": fp, "incident_id": inc_info["incident_id"], "hit_count": hit_count},
            )
            return {
                "ok": True,
                "deduplicated": True,
                "receiver": body.receiver,
                "fingerprint": fp,
                "incident_id": inc_info["incident_id"],
                "incident": inc_info,
            }
        raise HTTPException(
            status_code=409,
            detail="Webhook with this fingerprint is currently being processed. Please retry.",
        )

    upsert_webhook_delivery(
        fingerprint=fp,
        receiver=body.receiver,
        incident_id=result["incident_id"],
        alert_status=result["status"],
        now_iso=now_iso,
        increment_on_conflict=True,
    )
    return {"ok": True, "deduplicated": False, "fingerprint": fp, "receiver": body.receiver, "incident": result}


@router.post("/webhooks/alertmanager")
async def receive_alertmanager_webhook(request: Request) -> dict[str, Any]:
    raw_body = await request.body()
    return await asyncio.to_thread(_process_alertmanager_webhook, request, raw_body)


@router.get("/system/status")
def system_status(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    with db_session() as conn:
        inc_cnt = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        kb_cnt = conn.execute("SELECT COUNT(*) FROM kb_documents").fetchone()[0]
        svc_cnt = conn.execute("SELECT COUNT(*) FROM service_telemetry").fetchone()[0]
    return {
        "gemini_live": orchestrator.gemini.is_live,
        "gemini_model": orchestrator.gemini.model_name,
        "policy_version": settings.policy_version,
        "execution_mode": settings.execution_mode,
        "isolated_test_mode": settings.isolated_test_mode,
        "auth_required": True,
        "webhook_auth_configured": bool(settings.effective_webhook_secret),
        "webhook_url": "/api/webhooks/alertmanager",
        "counts": {"incidents": inc_cnt, "kb_documents": kb_cnt, "services": svc_cnt},
        "integrity": audit_service.verify_chain(),
    }


@router.post("/system/execution-mode")
def set_execution_mode(
    body: ExecutionModeRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    mode = (body.execution_mode or "").strip().upper()
    if mode not in ("DEMO", "SANDBOX", "LIVE"):
        raise HTTPException(status_code=400, detail="execution_mode must be DEMO, SANDBOX, or LIVE")
    prev = settings.execution_mode
    settings.execution_mode = mode  # type: ignore[assignment]
    audit_service.record_event(
        incident_id="SYSTEM",
        agent="Orchestrator",
        event_type="Decision",
        risk_tier="High",
        details=f"Execution mode changed from {prev} to {mode} by {principal.username}",
        actor=principal.display_name,
        result="Success",
        payload={"previous_mode": prev, "execution_mode": mode, "actor": principal.username},
    )
    return {"ok": True, "execution_mode": settings.execution_mode}


@router.post("/system/gemini-key")
def configure_gemini_runtime(
    body: GeminiConfigRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    live = orchestrator.gemini.configure(body.api_key, body.model)
    audit_service.record_event(
        incident_id="SYSTEM",
        agent="Orchestrator",
        event_type="Decision",
        risk_tier="High",
        details=f"Updated Gemini runtime configuration (live={live}, model={orchestrator.gemini.model_name})",
        actor=principal.display_name,
        result="Success",
        payload={"gemini_live": live, "gemini_model": orchestrator.gemini.model_name, "actor": principal.username},
    )
    return {
        "ok": True,
        "gemini_live": live,
        "gemini_model": orchestrator.gemini.model_name,
    }


@router.get("/host/metrics")
def live_host_metrics(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    return get_live_host_metrics()


class SandboxFaultRequest(BaseModel):
    fault_type: str = "disk-full"
    dispatch_incident: bool = True
    require_human_approval: bool = True
    simulate_validation_failure: bool = False


@router.get("/sandbox/status")
def get_sandbox_status(_user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    return sandbox_mgr.get_status()


@router.post("/sandbox/fault")
def inject_sandbox_fault(
    body: SandboxFaultRequest,
    principal: AuthenticatedUser = Depends(require_admin),
) -> dict[str, Any]:
    try:
        status = sandbox_mgr.inject_fault(body.fault_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    inc_result = None
    if body.dispatch_incident:
        real_logs = [entry["line"] for entry in status.get("recent_logs", [])]
        title_map = {
            "disk-full": "Sandbox disk archive accumulation on sandbox-target",
            "cpu-spike": "Sandbox worker CPU utilization > 95% on sandbox-target",
            "service-crash": "Sandbox HTTP 5xx failure spike on sandbox-target",
        }
        inc_result = orchestrator.ingest_custom_incident(
            title=title_map.get(body.fault_type, f"Sandbox fault {body.fault_type} on sandbox-target"),
            service="sandbox-target",
            severity="High" if body.fault_type == "disk-full" else "Medium",
            raw_alerts=[
                f"sandbox_logs_kb={status['logs_size_kb']}",
                f"sandbox_archive_files={status['archive_files']}",
            ],
            raw_logs=real_logs,
            require_human_approval=body.require_human_approval,
            simulate_validation_failure=body.simulate_validation_failure,
            execution_mode="SANDBOX",
            actor=principal.display_name,
        )
    else:
        audit_service.record_event(
            incident_id="SANDBOX",
            agent="Executor",
            event_type="Decision",
            risk_tier="Medium",
            details=f"Injected sandbox fault '{body.fault_type}' without incident dispatch",
            actor=principal.display_name,
            result="Success",
            payload={"fault_type": body.fault_type, "dispatch_incident": False, "actor": principal.username},
        )
    return {
        "ok": True,
        "sandbox": sandbox_mgr.get_status(),
        "incident": inc_result,
    }


@router.post("/sandbox/reset")
def reset_sandbox_target(principal: AuthenticatedUser = Depends(require_admin)) -> dict[str, Any]:
    audit_service.record_event(
        incident_id="SANDBOX",
        agent="Executor",
        event_type="Decision",
        risk_tier="Medium",
        details=f"Reset sandbox target by {principal.username}",
        actor=principal.display_name,
        result="Success",
        payload={"action": "SANDBOX_RESET", "actor": principal.username},
    )
    return {"ok": True, "sandbox": sandbox_mgr.reset()}
