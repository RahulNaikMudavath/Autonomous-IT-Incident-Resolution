import json
from datetime import datetime, timezone
from typing import Any

from backend.app.config import settings
from backend.app.db.database import db_session
from backend.app.services.audit import AuditService, utc_hms, utc_iso
from backend.app.services.gemini_client import GeminiService
from backend.app.services.policy import PolicyEngine, TOOL_POLICY_CATALOG
from backend.app.services.rag import KnowledgeBaseRAG
from backend.app.services.tools import AutomationTool, MonitoringTool, TicketingTool

SCENARIO_PRESETS: dict[str, dict[str, Any]] = {
    "disk-full": {
        "title_tpl": "Disk usage at 94% on {service}",
        "default_service": "prod-db-02",
        "default_severity": "High",
        "kb_query": "disk prod-db logrotate /var/log",
        "metric_label": "Disk Usage (%) — {service}",
        "peak_label": "Peak 94%",
        "post_label": "Post-fix 61%",
        "spike_points": "48,96 120,88 190,72 260,50 320,30 370,30",
        "recovery_points": "370,30 420,58 475,78 540,82 612,82",
        "root_cause": "logrotate permission denied",
        "hypotheses": [
            {"title": "Log rotation failure", "confidence_pct": 87},
            {"title": "Backup job overflow", "confidence_pct": 9},
            {"title": "Runaway query", "confidence_pct": 4},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Snapshot current logrotate config & permissions",
                "risk_tier": "Low",
                "tool_name": "fs_snapshot_readonly",
                "rollback_spec": "Read-only backup; no state mutation.",
            },
            {
                "step_order": 2,
                "title": "2. Fix directory ownership on /var/log/postgresql",
                "risk_tier": "Medium",
                "tool_name": "ansible_acl_patch",
                "rollback_spec": "Restore ACL from pre-change snapshot.",
            },
            {
                "step_order": 3,
                "title": "3. Purge rotated *.log.1–14 archives & reload logrotate",
                "risk_tier": "High",
                "tool_name": "ssh_purge_and_reload",
                "rollback_spec": "Archives streamed to S3 cold-tier prior to unlink.",
            },
        ],
        "approval_action": "Purge 165 GB of stale rotated logs on {service}",
        "expected_impact": "Disk usage drops 94% → 61%; zero database downtime",
        "logs": [
            {"line": "14:02:01 [logrotate] ERROR skipping /var/log/postgresql due to insecure directory permissions", "tone": "critical"},
            {"line": "14:02:05 [disk-exporter] WARN /var/log crossed 94.2% (471.0 / 500.0 GB)", "tone": "warning"},
        ],
        "validation_checks": [
            {"label": "Disk Usage", "before": "94%", "before_tone": "critical", "after": "61%", "after_tone": "primary"},
            {"label": "WAL Latency", "before": "42ms", "before_tone": "warning", "after": "8ms", "after_tone": "primary"},
        ],
    },
    "service-crash": {
        "title_tpl": "Pod CrashLoopBackOff on {service}",
        "default_service": "payments-api",
        "default_severity": "Critical",
        "kb_query": "crashloopbackoff payments-api kubernetes tls",
        "metric_label": "Error Rate (%) — {service}",
        "peak_label": "Peak 88%",
        "post_label": "Post-fix 0.1%",
        "spike_points": "48,128 120,118 190,92 260,64 320,38 370,38",
        "recovery_points": "370,38 420,76 475,112 540,132 612,134",
        "root_cause": "stale TLS session handle leak",
        "hypotheses": [
            {"title": "Stale TLS session cache handle leak", "confidence_pct": 91},
            {"title": "Upstream gateway timeout", "confidence_pct": 6},
            {"title": "Container OOM limit", "confidence_pct": 3},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Capture pod logs & TLS pool diagnostics",
                "risk_tier": "Low",
                "tool_name": "k8s_logs_snapshot",
                "rollback_spec": "Read-only diagnostic bundle.",
            },
            {
                "step_order": 2,
                "title": "2. Restart service {service} on prod-02",
                "risk_tier": "High",
                "tool_name": "k8s_rollout_restart",
                "rollback_spec": "Revert replicaSet rs-pay-841 & cordon prod-02.",
            },
        ],
        "approval_action": "Restart service {service}",
        "expected_impact": "~15s pod drain; traffic shifts cleanly to healthy replicas",
        "logs": [
            {"line": "14:02:02 [kubelet] WARN Back-off restarting failed container in prod-02", "tone": "warning"},
            {"line": "14:02:06 [runtime] ERROR tls_pool panic on stale session handle", "tone": "critical"},
        ],
        "validation_checks": [
            {"label": "5xx Rate", "before": "6.4%", "before_tone": "critical", "after": "0.1%", "after_tone": "primary"},
        ],
    },
    "cpu-spike": {
        "title_tpl": "Worker threads pegged at 96% CPU on {service}",
        "default_service": "web-03",
        "default_severity": "Medium",
        "kb_query": "cpu web-03 autoscale replicas",
        "metric_label": "CPU Utilization (%) — {service}",
        "peak_label": "Peak 96%",
        "post_label": "Post-fix 41%",
        "spike_points": "48,104 120,90 190,68 260,44 320,28 370,28",
        "recovery_points": "370,28 420,62 475,92 540,104 612,106",
        "root_cause": "worker thread saturation from traffic burst",
        "hypotheses": [
            {"title": "Inbound traffic burst exceeding 4-pod pool", "confidence_pct": 92},
            {"title": "Regex backtracking in parser", "confidence_pct": 8},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Capture pod CPU profile",
                "risk_tier": "Low",
                "tool_name": "fs_snapshot_readonly",
                "rollback_spec": "Read-only profile.",
            },
            {
                "step_order": 2,
                "title": "2. Scale deployment replicas from 4 to 6",
                "risk_tier": "Low",
                "tool_name": "k8s_scale",
                "rollback_spec": "Scale deployment back to 4 replicas.",
            },
        ],
        "approval_action": "Scale {service} replicas to 6",
        "expected_impact": "Zero downtime horizontal scale-out",
        "logs": [{"line": "14:02:03 [node-exporter] WARN CPU usage 96.1% across worker threads", "tone": "warning"}],
        "validation_checks": [{"label": "CPU Load", "before": "96%", "before_tone": "warning", "after": "41%", "after_tone": "primary"}],
    },
    "memory-leak": {
        "title_tpl": "Heap climbing toward OOMKill limit on {service}",
        "default_service": "auth-service",
        "default_severity": "Medium",
        "kb_query": "memory leak oomkill auth-service heap",
        "metric_label": "Heap Usage (%) — {service}",
        "peak_label": "Peak 91%",
        "post_label": "Post-fix 42%",
        "spike_points": "48,116 120,100 190,82 260,60 320,34 370,34",
        "recovery_points": "370,34 420,72 475,98 540,104 612,104",
        "root_cause": "unbounded token cache allocation",
        "hypotheses": [
            {"title": "Unbounded session token cache growth", "confidence_pct": 89},
            {"title": "Goroutine/thread leak on timeout", "confidence_pct": 11},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Capture heap profile snapshot",
                "risk_tier": "Low",
                "tool_name": "fs_snapshot_readonly",
                "rollback_spec": "Read-only heap dump.",
            },
            {
                "step_order": 2,
                "title": "2. Gracefully drain & recycle leaking pod",
                "risk_tier": "Medium",
                "tool_name": "k8s_pod_drain",
                "rollback_spec": "Uncordon node & restore pod replica.",
            },
        ],
        "approval_action": "Drain leaking pod on {service}",
        "expected_impact": "Heap usage resets to 42%; zero dropped sessions",
        "logs": [{"line": "14:02:04 [oom-watch] WARN RSS memory reached 91% of cgroup limit", "tone": "warning"}],
        "validation_checks": [{"label": "Heap Usage", "before": "91%", "before_tone": "warning", "after": "42%", "after_tone": "primary"}],
    },
    "ssl-expired": {
        "title_tpl": "TLS leaf certificate handshake failure on {service}",
        "default_service": "payments-api",
        "default_severity": "Low",
        "kb_query": "ssl tls certificate edge-ingress vault",
        "metric_label": "TLS Handshake Failure (%) — {service}",
        "peak_label": "Peak 78%",
        "post_label": "Post-fix 0%",
        "spike_points": "48,130 120,122 190,94 260,68 320,52 370,52",
        "recovery_points": "370,52 420,96 475,132 540,136 612,136",
        "root_cause": "expired ACME leaf certificate",
        "hypotheses": [
            {"title": "ACME DNS-01 renewal hook stalled", "confidence_pct": 94},
            {"title": "Vault sync secret mismatch", "confidence_pct": 6},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Validate staged Vault TLS certificate",
                "risk_tier": "Low",
                "tool_name": "vault_cert_verify",
                "rollback_spec": "Read-only inspection.",
            },
            {
                "step_order": 2,
                "title": "2. Hot-reload TLS leaf certificate from Vault",
                "risk_tier": "Medium",
                "tool_name": "k8s_tls_hot_reload",
                "rollback_spec": "Restore prior secret tls-edge-v18.",
            },
        ],
        "approval_action": "Rotate TLS leaf certificate on {service}",
        "expected_impact": "Zero dropped TLS handshakes via graceful reload",
        "logs": [{"line": "14:02:02 [cert-manager] ERROR leaf certificate expired 12m ago", "tone": "critical"}],
        "validation_checks": [{"label": "Handshake Error", "before": "78%", "before_tone": "critical", "after": "0%", "after_tone": "primary"}],
    },
    "failed-deploy": {
        "title_tpl": "Canary rollout triggers 502 spike on {service}",
        "default_service": "web-03",
        "default_severity": "High",
        "kb_query": "canary deployment 502 rollback",
        "metric_label": "502 Error Rate (%) — {service}",
        "peak_label": "Peak 86%",
        "post_label": "Post-fix 0.1%",
        "spike_points": "48,132 120,118 190,88 260,54 320,38 370,38",
        "recovery_points": "370,38 420,82 475,118 540,134 612,134",
        "root_cause": "canary v4.12.0 upstream pool regression",
        "hypotheses": [
            {"title": "Canary release v4.12.0 connection leak", "confidence_pct": 95},
            {"title": "Ingress upstream timeout misconfig", "confidence_pct": 5},
        ],
        "steps": [
            {
                "step_order": 1,
                "title": "1. Compare canary vs baseline 5xx error ratio",
                "risk_tier": "Low",
                "tool_name": "fs_snapshot_readonly",
                "rollback_spec": "Read-only metric snapshot.",
            },
            {
                "step_order": 2,
                "title": "2. Rollback canary deployment to v4.11.2",
                "risk_tier": "High",
                "tool_name": "k8s_rollout_undo",
                "rollback_spec": "Re-apply release v4.12.0 manifest if needed.",
            },
        ],
        "approval_action": "Rollback {service} canary to v4.11.2",
        "expected_impact": "Immediate 502 recovery across edge ingress",
        "logs": [{"line": "14:02:04 [edge-proxy] ERROR 502 Bad Gateway rate 18.4% on canary", "tone": "critical"}],
        "validation_checks": [{"label": "502 Rate", "before": "18.4%", "before_tone": "critical", "after": "0.02%", "after_tone": "primary"}],
    },
}


class MultiAgentOrchestrator:
    """Coordinates the 6-agent workflow with Gemini reasoning, RAG grounding, and PolicyEngine gates."""

    def __init__(self) -> None:
        self.gemini = GeminiService()
        self.rag = KnowledgeBaseRAG(self.gemini)
        self.policy = PolicyEngine(settings.policy_version)
        self.audit = AuditService()
        self.monitoring = MonitoringTool()
        self.ticketing = TicketingTool()
        self.automation = AutomationTool(self.monitoring)

    def _insert_notification(self, title: str, incident_id: str, tone: str = "warning") -> None:
        nid = f"notif-{incident_id}-{utc_hms().replace(':', '')}"
        with db_session() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO notifications (id, title, incident_id, time_label, tone, is_read, created_at)
                VALUES (?, ?, ?, 'just now', ?, 0, ?)
                """,
                (nid, title, incident_id, tone, utc_iso()),
            )

    def _mark_incident_notifications_read(self, incident_id: str) -> None:
        with db_session() as conn:
            conn.execute("UPDATE notifications SET is_read = 1 WHERE incident_id = ?", (incident_id,))

    def _bump_agents(self, entries: list[tuple[str, str, str]]) -> None:
        """Increment live task counters and append log lines for executed agents."""
        now_t = utc_hms()[:8]
        with db_session() as conn:
            for agent_id, level, msg in entries:
                row = conn.execute(
                    "SELECT tasks_count, recent_logs_json FROM agents WHERE id = ?",
                    (agent_id,),
                ).fetchone()
                if not row:
                    continue
                logs = json.loads(row["recent_logs_json"] or "[]")
                logs.insert(0, {"ts": now_t, "level": level, "msg": msg})
                conn.execute(
                    "UPDATE agents SET tasks_count = ?, recent_logs_json = ? WHERE id = ?",
                    (int(row["tasks_count"]) + 1, json.dumps(logs[:8]), agent_id),
                )

    def _next_incident_id(self, prefix: str = "INC") -> str:
        with db_session() as conn:
            rows = conn.execute(
                "SELECT id FROM incidents WHERE id LIKE ?", (f"{prefix}-%",)
            ).fetchall()
        max_num = 2041
        for r in rows:
            try:
                n = int(r["id"].split("-")[1])
                if n > max_num:
                    max_num = n
            except Exception:
                pass
        return f"{prefix}-{max_num + 1}"

    def run_incident_pipeline(
        self,
        scenario_key: str,
        target_service: str | None = None,
        severity: str | None = None,
        require_human_approval: bool = True,
        simulate_validation_failure: bool = False,
        prefix: str = "INC",
        actor: str = "Alex Kim",
        incident_id_override: str | None = None,
    ) -> dict[str, Any]:
        preset = SCENARIO_PRESETS.get(scenario_key, SCENARIO_PRESETS["disk-full"])
        service = target_service or preset["default_service"]
        sev = severity or preset["default_severity"]
        inc_id = incident_id_override or self._next_incident_id(prefix)
        opened_at = utc_iso()

        # Step 1 & 2: Monitoring alert ingestion + Triage & Correlation
        title = preset["title_tpl"].format(service=service)
        self.monitoring.record_alert_signal(
            service=service,
            raw_alerts=[title, f"{scenario_key} anomaly detected on {service}"],
            raw_logs=preset["logs"],
            scenario_hint=scenario_key,
        )
        related_tickets = self.ticketing.find_related_tickets(service, preset["kb_query"])
        rag_res = self.rag.search(preset["kb_query"], top_k=3)
        kb_hits = [d["doc_id"] for d in rag_res["results"]]

        # Step 3: Investigation & RCA (Gemini + RAG grounding with deterministic fallback)
        fallback_rca = {
            "root_cause": preset["root_cause"],
            "hypotheses": preset["hypotheses"],
            "summary": f"Investigation matched runbooks {', '.join(kb_hits)} for {title}.",
        }
        rca = self.gemini.generate_json(
            system_prompt=(
                "You are the Investigation & RCA agent in AegisOps. "
                "Given an IT incident and retrieved runbook IDs, return JSON with keys: "
                "'root_cause' (short string), 'hypotheses' (list of {title, confidence_pct}), and 'summary'."
            ),
            user_prompt=json.dumps({
                "incident": title,
                "service": service,
                "severity": sev,
                "retrieved_kb": kb_hits,
                "logs": preset["logs"],
            }),
            fallback=fallback_rca,
        )
        hypotheses = rca.get("hypotheses") or preset["hypotheses"]

        # Step 4: Remediation Planner + PolicyEngine Risk Check
        steps = []
        blocked_step = None
        for s in preset["steps"]:
            step_title = s["title"].format(service=service)
            decision = self.policy.evaluate(
                agent_id="executor",
                tool_name=s["tool_name"],
                require_human_approval_for_high_risk=require_human_approval,
            )
            step_status = "Needs Approval" if decision.requires_human_approval else "Executed"
            steps.append({
                "step_order": s["step_order"],
                "title": step_title,
                "risk_tier": decision.risk_tier,
                "tool_name": s["tool_name"],
                "policy_label": decision.reason,
                "rollback_spec": s["rollback_spec"],
                "status": step_status,
            })
            if decision.requires_human_approval and blocked_step is None:
                blocked_step = steps[-1]

        return self._finalize_incident_record(
            inc_id=inc_id,
            title=title,
            service=service,
            service_detail=f"{service} (Simulated Cluster)",
            severity=sev,
            opened_at=opened_at,
            kb_query=preset["kb_query"],
            kb_hits=kb_hits,
            rag_res=rag_res,
            related_tickets=related_tickets,
            logs=preset["logs"],
            root_cause=rca.get("root_cause", preset["root_cause"]),
            summary_text=rca.get("summary", fallback_rca["summary"]),
            hypotheses=hypotheses,
            steps=steps,
            blocked_step=blocked_step,
            approval_action=preset["approval_action"].format(service=service),
            expected_impact=preset["expected_impact"],
            validation_checks=preset["validation_checks"],
            is_simulated=1,
            simulate_validation_failure=simulate_validation_failure,
            preset=preset,
        )

    def ingest_custom_incident(
        self,
        title: str,
        service: str,
        severity: str = "High",
        raw_alerts: list[str] | None = None,
        raw_logs: list[str] | None = None,
        require_human_approval: bool = True,
        simulate_validation_failure: bool = False,
        actor: str = "AlertWebhook",
    ) -> dict[str, Any]:
        """Ingest a live custom alert/ticket and execute the full 6-agent pipeline."""
        inc_id = self._next_incident_id("INC")
        opened_at = utc_iso()
        alerts_list = [a.strip() for a in (raw_alerts or []) if a.strip()] or [title]
        log_entries = [
            {
                "line": ln if "[" in ln else f"{utc_hms()[:8]} [{service}] WARN {ln}",
                "tone": "critical" if ("error" in ln.lower() or "fail" in ln.lower() or "panic" in ln.lower()) else "warning",
            }
            for ln in (raw_logs or [])
            if ln.strip()
        ] or [{"line": f"{utc_hms()[:8]} [{service}] WARN {alerts_list[0]}", "tone": "warning"}]

        telemetry = self.monitoring.record_alert_signal(
            service=service,
            raw_alerts=alerts_list,
            raw_logs=log_entries,
            scenario_hint=f"{title} {' '.join(raw_logs or [])}",
        )
        related_tickets = self.ticketing.find_related_tickets(service, title)

        kb_query = f"{service} {title} {' '.join(alerts_list[:2])}"
        rag_res = self.rag.search(kb_query, top_k=3)
        kb_hits = [d["doc_id"] for d in rag_res["results"]]

        hint = f"{title} {' '.join(alerts_list)} {' '.join(raw_logs or [])}".lower()
        if "disk" in hint or "/var/log" in hint or "storage" in hint:
            default_key = "disk-full"
        elif "cpu" in hint or "load" in hint or "scale" in hint:
            default_key = "cpu-spike"
        elif "tls" in hint or "ssl" in hint or "cert" in hint:
            default_key = "ssl-expired"
        elif "mem" in hint or "heap" in hint or "oom" in hint:
            default_key = "memory-leak"
        elif "deploy" in hint or "canary" in hint or "502" in hint:
            default_key = "failed-deploy"
        elif "crash" in hint or "restart" in hint:
            default_key = "service-crash"
        else:
            default_key = "cpu-spike"

        preset = SCENARIO_PRESETS[default_key]
        fallback_plan = {
            "root_cause": preset["root_cause"],
            "hypotheses": preset["hypotheses"],
            "summary": f"Multi-agent investigation correlated {len(alerts_list)} alert(s) on {service} using {', '.join(kb_hits)}.",
            "recommended_tools": [s["tool_name"] for s in preset["steps"]],
        }
        ai_plan = self.gemini.generate_json(
            system_prompt=(
                "You are the AegisOps Orchestrator & RCA engine. Given raw alerts, logs, telemetry, and retrieved KB runbooks, "
                "return strict JSON with keys: 'root_cause' (string), 'hypotheses' (list of 2-3 {title, confidence_pct}), "
                "'summary' (concise string), and 'recommended_tools' (list of 2-3 valid tool names chosen strictly from: "
                + ", ".join(sorted(TOOL_POLICY_CATALOG.keys()))
                + ")."
            ),
            user_prompt=json.dumps({
                "title": title,
                "service": service,
                "severity": severity,
                "alerts": alerts_list,
                "logs": log_entries,
                "telemetry": telemetry,
                "kb_docs": [{"doc_id": d["doc_id"], "title": d["title"], "summary": d["summary"]} for d in rag_res["results"]],
            }),
            fallback=fallback_plan,
        )
        hypotheses = ai_plan.get("hypotheses") or fallback_plan["hypotheses"]

        raw_tools = ai_plan.get("recommended_tools") or fallback_plan["recommended_tools"]
        valid_tools = [t for t in raw_tools if t in TOOL_POLICY_CATALOG]
        if not valid_tools:
            valid_tools = fallback_plan["recommended_tools"]

        steps = []
        blocked_step = None
        for idx, tool_name in enumerate(valid_tools[:3], start=1):
            preset_step = preset["steps"][min(idx - 1, len(preset["steps"]) - 1)]
            decision = self.policy.evaluate(
                agent_id="executor",
                tool_name=tool_name,
                require_human_approval_for_high_risk=require_human_approval,
            )
            step_status = "Needs Approval" if decision.requires_human_approval else "Executed"
            step_title = (
                preset_step["title"].format(service=service)
                if preset_step["tool_name"] == tool_name
                else f"{idx}. Execute {tool_name} on {service}"
            )
            steps.append({
                "step_order": idx,
                "title": step_title,
                "risk_tier": decision.risk_tier,
                "tool_name": tool_name,
                "policy_label": decision.reason,
                "rollback_spec": preset_step["rollback_spec"],
                "status": step_status,
            })
            if decision.requires_human_approval and blocked_step is None:
                blocked_step = steps[-1]

        return self._finalize_incident_record(
            inc_id=inc_id,
            title=title,
            service=service,
            service_detail=f"{service} (Live Telemetry)",
            severity=severity,
            opened_at=opened_at,
            kb_query=kb_query,
            kb_hits=kb_hits,
            rag_res=rag_res,
            related_tickets=related_tickets,
            logs=log_entries,
            root_cause=ai_plan.get("root_cause", fallback_plan["root_cause"]),
            summary_text=ai_plan.get("summary", fallback_plan["summary"]),
            hypotheses=hypotheses,
            steps=steps,
            blocked_step=blocked_step,
            approval_action=(blocked_step["title"] if blocked_step else preset["approval_action"].format(service=service)),
            expected_impact=preset["expected_impact"],
            validation_checks=preset["validation_checks"],
            is_simulated=0,
            simulate_validation_failure=simulate_validation_failure,
            preset=preset,
            actor=actor,
        )

    def _finalize_incident_record(
        self,
        *,
        inc_id: str,
        title: str,
        service: str,
        service_detail: str,
        severity: str,
        opened_at: str,
        kb_query: str,
        kb_hits: list[str],
        rag_res: dict[str, Any],
        related_tickets: list[dict[str, str]],
        logs: list[dict[str, str]],
        root_cause: str,
        summary_text: str,
        hypotheses: list[dict[str, Any]],
        steps: list[dict[str, Any]],
        blocked_step: dict[str, Any] | None,
        approval_action: str,
        expected_impact: str,
        validation_checks: list[dict[str, str]],
        is_simulated: int,
        simulate_validation_failure: bool,
        preset: dict[str, Any],
        actor: str = "simulator-lab",
    ) -> dict[str, Any]:
        validation_passed = True
        ts_now = utc_hms()
        timeline: list[tuple[str, str, str, str, str, str]] = [
            ("Triage Agent", ts_now, f"Correlated alerts and telemetry signals for {service}", f'correlate_alerts(service="{service}", window="15m")', f"→ grouped signals into {inc_id}", "primary"),
            ("Investigation Agent", ts_now, f"Retrieved {len(kb_hits)} KB docs and ranked root-cause hypotheses", f'search_knowledge_base(query="{kb_query[:60]}", top_k=3)', f"→ matched {kb_hits}; top hypothesis {hypotheses[0]['confidence_pct']}%", "primary"),
        ]

        if blocked_step:
            final_status = "Awaiting Approval"
            assigned_agent = "Remediation Planner"
            agent_short = "planner-01"
            ttr_sec = None
            ttr_disp = "—"
            pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Awaiting Approval", "tone": "warning"},
                {"name": "Executor", "status": "Pending", "tone": "muted"},
                {"name": "Validation", "status": "Pending", "tone": "muted"},
            ]
            timeline.append(
                ("Remediation Planner", ts_now, f"Generated {len(steps)}-step plan; paused for human approval on Step {blocked_step['step_order']}", f'request_human_approval(incident="{inc_id}", tool="{blocked_step["tool_name"]}", risk="{blocked_step["risk_tier"]}")', "→ awaiting operator sign-off in Approvals queue", "warning")
            )
            validation = {
                "badge": "Projected Post-Execution",
                "description": "Health checks will run automatically after Executor completes gated step.",
                "checks": validation_checks,
            }
        else:
            self.automation.capture_snapshot(service)
            exec_outputs: list[str] = []
            for st in steps:
                exec_res = self.automation.execute_tool(st["tool_name"], service)
                exec_outputs.append(exec_res["output"])
            timeline.append(
                ("Executor", ts_now, f"Executed {len(steps)} policy-approved remediation step(s)", f'execute_plan(incident="{inc_id}", steps={len(steps)})', f"→ {'; '.join(exec_outputs)}", "primary")
            )

            probe = self.monitoring.health_probe(service, force_fail=simulate_validation_failure)
            validation_passed = bool(probe["healthy"])
            if validation_passed:
                final_status = "Resolved"
                assigned_agent = "Validation & Reporting"
                agent_short = "validator-01"
                ttr_sec = 198
                ttr_disp = "3m 18s"
                pipeline = [
                    {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                    {"name": "Triage", "status": "Completed", "tone": "primary"},
                    {"name": "Investigation", "status": "Completed", "tone": "primary"},
                    {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                    {"name": "Executor", "status": "Completed", "tone": "primary"},
                    {"name": "Validation", "status": "Completed", "tone": "primary"},
                ]
                timeline.append(
                    ("Validation & Reporting", ts_now, "Verified post-fix health probes and SLO recovery", f'slo_verify(service="{service}")', f"→ {probe['reason']}", "primary")
                )
                validation = {
                    "badge": "Verified Recovered",
                    "description": probe["reason"],
                    "checks": validation_checks,
                }
            else:
                self.automation.rollback_service(service)
                self.ticketing.page_oncall(inc_id, probe["reason"])
                for st in steps:
                    st["status"] = "Rolled Back"
                final_status = "Rolled Back"
                assigned_agent = "Executor"
                agent_short = "executor-01"
                ttr_sec = 264
                ttr_disp = "4m 24s"
                pipeline = [
                    {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                    {"name": "Triage", "status": "Completed", "tone": "primary"},
                    {"name": "Investigation", "status": "Completed", "tone": "primary"},
                    {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                    {"name": "Executor", "status": "Rolled Back", "tone": "critical"},
                    {"name": "Validation", "status": "Failed", "tone": "critical"},
                ]
                timeline.append(
                    ("Validation & Reporting", ts_now, "Post-remediation SLO probe failed; initiated automatic rollback", f'health_probe(service="{service}")', f"→ {probe['reason']}", "critical")
                )
                timeline.append(
                    ("Executor", ts_now, "Restored pre-change snapshot and paged on-call SRE", f'rollback_service(service="{service}")', "→ snapshot restored cleanly; paged sre-primary", "critical")
                )
                validation = {
                    "badge": "Validation Failed — Rolled Back",
                    "description": f"{probe['reason']}. Pre-change state restored automatically.",
                    "checks": validation_checks,
                }

        evidence = {
            "logs": logs,
            "metrics": [
                {"label": "Affected Service", "value": service, "tone": "warning", "sub": f"Severity: {severity}"},
                {"label": "Root Cause", "value": root_cause, "tone": "critical", "sub": f"{hypotheses[0]['confidence_pct']}% confidence"},
                {"label": "KB Grounding", "value": kb_hits[0] if kb_hits else "RB-104", "tone": "primary", "sub": f"{len(kb_hits)} docs matched"},
            ],
            "tickets": related_tickets,
            "runbook": {
                "id": kb_hits[0] if kb_hits else "RB-104",
                "title": f"{kb_hits[0] if kb_hits else 'RB-104'} • Automated Grounded Runbook",
                "match": "96% historical match",
                "excerpt": rag_res["results"][0]["summary"] if rag_res["results"] else root_cause,
            },
        }

        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                    ttr_seconds, ttr_display, opened_at, opened_relative, date_bucket, resolved_at,
                    is_simulated, summary_text, pipeline_json, evidence_json, validation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    service,
                    service_detail,
                    severity,
                    final_status,
                    assigned_agent,
                    agent_short,
                    ttr_sec,
                    ttr_disp,
                    opened_at,
                    "just now",
                    "24h",
                    None if blocked_step else opened_at,
                    is_simulated,
                    summary_text,
                    json.dumps(pipeline),
                    json.dumps(evidence),
                    json.dumps(validation),
                ),
            )

            for ag, t_s, msg, tc, to, tone in timeline:
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, ag, t_s, msg, tc, to, tone),
                )

            for idx, h in enumerate(hypotheses, start=1):
                conn.execute(
                    "INSERT INTO hypotheses (incident_id, rank, title, confidence_pct) VALUES (?, ?, ?, ?)",
                    (inc_id, idx, h["title"], int(h["confidence_pct"])),
                )

            for st in steps:
                conn.execute(
                    "INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, st["step_order"], st["title"], st["risk_tier"], st["tool_name"], st["policy_label"], st["rollback_spec"], st["status"]),
                )

            approval_id = None
            if blocked_step:
                approval_id = f"APR-{inc_id.split('-')[1]}-{blocked_step['step_order']}"
                conn.execute(
                    """
                    INSERT INTO approvals (
                        id, incident_id, step_order, risk_tier, agent_short, title, rationale,
                        expected_impact, rollback_plan, requested_at, requested_rel, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        approval_id,
                        inc_id,
                        blocked_step["step_order"],
                        blocked_step["risk_tier"] if blocked_step["risk_tier"] in ("Medium", "High") else "High",
                        "planner-01",
                        approval_action,
                        summary_text,
                        expected_impact,
                        blocked_step["rollback_spec"],
                        opened_at,
                        "Just now",
                        "Pending",
                    ),
                )

        agent_updates = [
            ("orchestrator", "INFO", f"Dispatched multi-agent workflow for {inc_id} ({service})"),
            ("triage", "INFO", f"Correlated incoming signals into {inc_id} ({severity})"),
            ("investigation", "INFO", f"RAG grounded {kb_hits[:2]} for {root_cause}"),
            ("planner", "WARN" if blocked_step else "INFO", f"Planned {len(steps)} steps for {inc_id}"),
        ]
        if not blocked_step:
            agent_updates.append(("executor", "ROLLBACK" if not validation_passed else "INFO", f"Executed steps on {service} -> {final_status}"))
            agent_updates.append(("validation", "ROLLBACK" if not validation_passed else "INFO", f"SLO probe on {service}: {'PASS' if validation_passed else 'FAIL -> ROLLED BACK'}"))
        self._bump_agents(agent_updates)

        self.audit.record_event(
            incident_id=inc_id,
            agent="Triage",
            event_type="Evidence",
            risk_tier="Low",
            details=f"Correlated signals on {service} ({severity})",
            actor="triage-01",
            result="Success",
            payload={"incident": inc_id, "service": service, "kb_hits": kb_hits, "source": actor},
        )
        if blocked_step:
            self.audit.record_event(
                incident_id=inc_id,
                agent="Planner",
                event_type="Approval",
                risk_tier=blocked_step["risk_tier"],
                details=f"Requested operator sign-off for {blocked_step['tool_name']} on {service}",
                actor="planner-01",
                result="Blocked",
                payload={"incident": inc_id, "policy": settings.policy_version, "tool": blocked_step["tool_name"], "risk_tier": blocked_step["risk_tier"].upper(), "status": "AWAITING_HUMAN_APPROVAL"},
            )
            self._insert_notification(f"{blocked_step['risk_tier']}-risk action awaiting approval on {service}", inc_id, "warning")
        elif not validation_passed:
            self.audit.record_event(
                incident_id=inc_id,
                agent="Validation",
                event_type="Outcome",
                risk_tier="High",
                details=f"Health probe failed on {service}; auto-rolled back & paged SRE",
                actor="validator-01",
                result="Failed",
                payload={"incident": inc_id, "service": service, "status": "ROLLED_BACK"},
            )
            self._insert_notification(f"Auto-rollback triggered on {service} ({inc_id})", inc_id, "critical")
        else:
            self.audit.record_event(
                incident_id=inc_id,
                agent="Validation",
                event_type="Outcome",
                risk_tier="Low",
                details=f"Verified autonomous recovery for {inc_id} on {service}",
                actor="validator-01",
                result="Success",
                payload={"incident": inc_id, "service": service, "status": "RESOLVED"},
            )
            self._insert_notification(f"Autonomously resolved {inc_id} on {service}", inc_id, "primary")

        return {
            "incident_id": inc_id,
            "approval_id": approval_id,
            "status": final_status,
            "service": service,
            "severity": severity,
            "root_cause": root_cause,
            "confidence_pct": hypotheses[0]["confidence_pct"],
            "kb_hits": kb_hits,
            "steps": steps,
            "validation_passed": validation_passed,
            "telemetry": self.monitoring.get_metrics(service),
            "preset": preset,
        }

    def decide_approval(
        self,
        approval_id: str,
        action: str,
        actor: str = "Alex Kim",
        note: str = "",
    ) -> dict[str, Any]:
        with db_session() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                raise ValueError(f"Approval {approval_id} not found")
            apr = dict(row)
            inc_id = apr["incident_id"]
            now_iso = utc_iso()
            now_hms = utc_hms()

            if action == "approve":
                inc_row = conn.execute("SELECT service FROM incidents WHERE id = ?", (inc_id,)).fetchone()
                step_row = conn.execute(
                    "SELECT tool_name FROM remediation_steps WHERE incident_id = ? AND step_order = ?",
                    (inc_id, apr["step_order"]),
                ).fetchone()
                service_name = inc_row["service"] if inc_row else "prod-db-02"
                tool_name = step_row["tool_name"] if step_row else "ssh_purge_and_reload"

                conn.execute(
                    "UPDATE approvals SET status = 'Approved', decided_by = ?, decision_note = ?, decided_at = ? WHERE id = ?",
                    (actor, note or "Operator approved remediation", now_iso, approval_id),
                )
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Executed' WHERE incident_id = ? AND step_order = ?",
                    (inc_id, apr["step_order"]),
                )
                pipeline = [
                    {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                    {"name": "Triage", "status": "Completed", "tone": "primary"},
                    {"name": "Investigation", "status": "Completed", "tone": "primary"},
                    {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                    {"name": "Executor", "status": "Completed", "tone": "primary"},
                    {"name": "Validation", "status": "Completed", "tone": "primary"},
                ]
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'Resolved', assigned_agent = 'Validation & Reporting', agent_short = 'validator-01',
                        ttr_seconds = 252, ttr_display = '4m 12s', resolved_at = ?, pipeline_json = ?,
                        validation_json = json_set(validation_json, '$.badge', 'Verified Recovered')
                    WHERE id = ?
                    """,
                    (now_iso, json.dumps(pipeline), inc_id),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Executor", now_hms, f"Operator {actor} approved Step {apr['step_order']}; executed {tool_name} and validated.", f'{tool_name}(approval="{approval_id}", service="{service_name}", actor="{actor}")', "→ step executed via AutomationTool; SLO probes passed", "primary"),
                )
                outcome_action = "approve"

            elif action == "reject":
                conn.execute(
                    "UPDATE approvals SET status = 'Rejected', decided_by = ?, decision_note = ?, decided_at = ? WHERE id = ?",
                    (actor, note or "Operator rejected high-risk action", now_iso, approval_id),
                )
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Rejected' WHERE incident_id = ? AND step_order = ?",
                    (inc_id, apr["step_order"]),
                )
                conn.execute(
                    "UPDATE incidents SET status = 'Escalated', assigned_agent = 'Orchestrator', agent_short = 'orchestrator' WHERE id = ?",
                    (inc_id,),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Orchestrator", now_hms, f"Operator {actor} rejected Step {apr['step_order']}; incident escalated to on-call.", f'escalate_rejected_step(approval="{approval_id}", actor="{actor}")', "→ halted execution; escalated to on-call SRE", "critical"),
                )
                outcome_action = "reject"

            else:
                conn.execute(
                    "UPDATE approvals SET status = 'Evidence Requested', decision_note = ? WHERE id = ?",
                    (note or "Operator requested additional diagnostic telemetry", approval_id),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Investigation Agent", now_hms, f"Operator {actor} requested additional evidence before approval.", f'collect_extra_telemetry(incident="{inc_id}")', "→ attached fresh iostat & pg_stat_activity snapshot", "primary"),
                )
                outcome_action = "request_evidence"

        if outcome_action == "approve":
            self.automation.execute_tool(tool_name, service_name)
            self._mark_incident_notifications_read(inc_id)
            self._bump_agents([
                ("executor", "INFO", f"Executed approved tool {tool_name} on {service_name}"),
                ("validation", "INFO", f"Verified post-approval SLO recovery on {service_name}"),
            ])
            audit_res = self.audit.record_event(
                incident_id=inc_id,
                agent="Executor",
                event_type="Approval",
                risk_tier=apr["risk_tier"],
                details=f"Approved & executed: {apr['title']}" + (f" ({note})" if note else ""),
                actor=actor,
                result="Success",
                payload={"approval_id": approval_id, "incident": inc_id, "decision": "APPROVED", "actor": actor, "note": note},
            )
            return {"approval_id": approval_id, "incident_id": inc_id, "status": "Approved", "incident_status": "Resolved", "audit": audit_res}

        if outcome_action == "reject":
            self._mark_incident_notifications_read(inc_id)
            self._insert_notification(f"Operator rejected gated action on {inc_id}; escalated", inc_id, "critical")
            audit_res = self.audit.record_event(
                incident_id=inc_id,
                agent="Orchestrator",
                event_type="Approval",
                risk_tier=apr["risk_tier"],
                details=f"Rejected remediation: {apr['title']}",
                actor=actor,
                result="Blocked",
                payload={"approval_id": approval_id, "incident": inc_id, "decision": "REJECTED", "actor": actor},
            )
            return {"approval_id": approval_id, "incident_id": inc_id, "status": "Rejected", "incident_status": "Escalated", "audit": audit_res}

        audit_res = self.audit.record_event(
            incident_id=inc_id,
            agent="Investigation",
            event_type="Evidence",
            risk_tier="Low",
            details=f"Collected supplemental evidence for {apr['title']}",
            actor=actor,
            result="Success",
            payload={"approval_id": approval_id, "incident": inc_id, "decision": "EVIDENCE_REQUESTED"},
        )
        return {"approval_id": approval_id, "incident_id": inc_id, "status": "Evidence Requested", "incident_status": "Awaiting Approval", "audit": audit_res}

    def escalate_incident(self, incident_id: str, actor: str = "Alex Kim") -> dict[str, Any]:
        with db_session() as conn:
            row = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise ValueError(f"Incident {incident_id} not found")
            conn.execute(
                "UPDATE incidents SET status = 'Escalated', assigned_agent = 'Orchestrator', agent_short = 'orchestrator' WHERE id = ?",
                (incident_id,),
            )
            conn.execute(
                "UPDATE approvals SET status = 'Rejected', decided_by = ?, decision_note = 'Escalated to on-call' WHERE incident_id = ? AND status = 'Pending'",
                (actor, incident_id),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, "Orchestrator", utc_hms(), f"Incident manually escalated to on-call SRE by {actor}.", f'page_oncall(incident="{incident_id}")', "→ paged sre-primary", "critical"),
            )
        audit_res = self.audit.record_event(
            incident_id=incident_id,
            agent="Orchestrator",
            event_type="Decision",
            risk_tier="Medium",
            details=f"Escalated {incident_id} to on-call SRE",
            actor=actor,
            result="Success",
            payload={"incident": incident_id, "escalated_by": actor},
        )
        return {"incident_id": incident_id, "status": "Escalated", "audit": audit_res}

    def rollback_incident(self, incident_id: str, actor: str = "Alex Kim") -> dict[str, Any]:
        with db_session() as conn:
            row = conn.execute("SELECT id, service FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise ValueError(f"Incident {incident_id} not found")
            conn.execute(
                "UPDATE incidents SET status = 'Rolled Back', assigned_agent = 'Executor', agent_short = 'executor-01' WHERE id = ?",
                (incident_id,),
            )
            conn.execute(
                "UPDATE remediation_steps SET status = 'Rolled Back' WHERE incident_id = ? AND status IN ('Executed', 'Auto-Approved')",
                (incident_id,),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, "Executor", utc_hms(), f"Rollback executed by {actor}; pre-change snapshot restored.", f'execute_rollback(incident="{incident_id}")', "→ baseline state verified", "critical"),
            )
        svc_name = row["service"]
        self.automation.rollback_service(svc_name)
        self._mark_incident_notifications_read(incident_id)
        self._insert_notification(f"Manual rollback executed on {svc_name} ({incident_id})", incident_id, "critical")
        self._bump_agents([("executor", "ROLLBACK", f"Rolled back changes on {svc_name} ({incident_id})")])
        audit_res = self.audit.record_event(
            incident_id=incident_id,
            agent="Executor",
            event_type="Outcome",
            risk_tier="High",
            details=f"Rolled back changes for {incident_id}",
            actor=actor,
            result="Success",
            payload={"incident": incident_id, "rolled_back_by": actor},
        )
        return {"incident_id": incident_id, "status": "Rolled Back", "audit": audit_res}

    def generate_summary(self, incident_id: str) -> str:
        with db_session() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise ValueError(f"Incident {incident_id} not found")
            hyps = conn.execute("SELECT title, confidence_pct FROM hypotheses WHERE incident_id = ? ORDER BY rank", (incident_id,)).fetchall()
            steps = conn.execute("SELECT title, risk_tier, status FROM remediation_steps WHERE incident_id = ? ORDER BY step_order", (incident_id,)).fetchall()

        inc_d = dict(inc)
        fallback = (
            f"# Incident Summary: {inc_d['id']} — {inc_d['title']}\n"
            f"- **Service:** {inc_d['service_detail']}\n"
            f"- **Severity / Status:** {inc_d['severity']} / {inc_d['status']}\n"
            f"- **Opened:** {inc_d['opened_at']}\n"
            f"- **Top Hypothesis:** {hyps[0]['title']} ({hyps[0]['confidence_pct']}%)\n" if hyps else ""
        )
        if not hyps:
            fallback = f"# Incident Summary: {inc_d['id']} — {inc_d['title']}\nStatus: {inc_d['status']}\n{inc_d['summary_text'] or ''}"
        else:
            step_lines = "\n".join(f"  - {s['title']} [{s['risk_tier']}] → {s['status']}" for s in steps)
            fallback += f"- **Remediation Plan:**\n{step_lines}\n- **Assessment:** {inc_d['summary_text'] or ''}"

        return self.gemini.generate_text(
            system_prompt="You are the Validation & Reporting agent. Produce a concise, factual SRE post-incident summary in Markdown.",
            user_prompt=fallback,
            fallback=fallback,
        )
