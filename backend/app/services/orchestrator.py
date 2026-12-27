from datetime import datetime, timezone
import json
from typing import Any

from backend.app.config import settings
from backend.app.db.database import db_session
from backend.app.services.audit import AuditService, utc_hms, utc_iso
from backend.app.services.gemini_client import GeminiService
from backend.app.services.idempotency import (
    assert_and_complete_in_tx,
    assert_reservation_owner,
    immediate_tx,
)
from backend.app.services.policy import PolicyEngine, TOOL_POLICY_CATALOG
from backend.app.services.rag import KnowledgeBaseRAG
from backend.app.services.tools import AutomationTool, MonitoringTool, TicketingTool


class ConflictError(Exception):
    """Raised when an incident or approval state transition is invalid or already decided."""


class UnsupportedScenarioError(ValueError):
    """Raised when an explicit simulator scenario preset is unknown."""


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = ts.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _format_duration_display(seconds: int) -> str:
    sec = max(0, int(seconds))
    hours, rem = divmod(sec, 3600)
    mins, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h {mins:02d}m {secs:02d}s"
    return f"{mins}m {secs:02d}s"


def _compute_elapsed_ttr(opened_at: str, ended_at: str) -> tuple[int, str]:
    start_dt = _parse_utc(opened_at)
    end_dt = _parse_utc(ended_at)
    if not start_dt or not end_dt:
        return 0, "0m 00s"
    elapsed = max(0, int(round((end_dt - start_dt).total_seconds())))
    return elapsed, _format_duration_display(elapsed)


_SCENARIO_SIGNALS: dict[str, dict[str, Any]] = {
    "disk-full": {
        "keywords": ("disk", "/var/log", "storage", "filesystem", "inode", "logrotate", "highdiskusage"),
    },
    "cpu-spike": {
        "keywords": ("cpu", "cpu_utilization", "worker threads", "throttl", "load average", "autoscale", "highcpuutilization"),
    },
    "ssl-expired": {
        "keywords": ("tls", "ssl", "cert", "certificate", "x509", "handshake", "acme"),
    },
    "memory-leak": {
        "keywords": ("memory", "heap", "oom", "oomkill", "rss memory", "gc pause"),
    },
    "failed-deploy": {
        "keywords": ("canary", "deploy", "502", "bad gateway", "rollout"),
    },
    "service-crash": {
        "keywords": ("crashloop", "crash", "panic", "segfault", "5xx", "restart"),
    },
}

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

    def _record_transition(
        self,
        conn,
        incident_id: str,
        from_status: str | None,
        to_status: str,
        actor: str,
        reason: str = "",
        timestamp: str | None = None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO incident_transitions (incident_id, from_status, to_status, actor, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (incident_id, from_status, to_status, actor, reason, timestamp or utc_iso()),
        )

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

    def _resolve_execution_mode(self, execution_mode: str | None) -> str:
        mode = (execution_mode or settings.execution_mode or "DEMO").strip().upper()
        if mode not in ("DEMO", "SANDBOX", "LIVE"):
            raise ValueError(f"Unsupported execution mode '{execution_mode}'. Must be DEMO, SANDBOX, or LIVE.")
        return mode

    def _classify_incident_from_evidence(
        self,
        title: str,
        alerts_list: list[str],
        raw_logs: list[str],
        telemetry: dict[str, Any],
    ) -> tuple[str | None, list[str]]:
        """Evidence-based classification; returns (None, []) when signals do not match any supported runbook."""
        hint = f"{title} {' '.join(alerts_list)} {' '.join(raw_logs)}".lower()
        scores: dict[str, int] = {}
        matched_signals: dict[str, list[str]] = {}

        for key, spec in _SCENARIO_SIGNALS.items():
            hits = [kw for kw in spec["keywords"] if kw in hint]
            if hits:
                scores[key] = len(hits) * 2
                matched_signals[key] = hits

        if float(telemetry.get("disk_pct", 0.0)) >= 85.0:
            scores["disk-full"] = scores.get("disk-full", 0) + 2
            matched_signals.setdefault("disk-full", []).append(f"telemetry.disk_pct={telemetry['disk_pct']}%")
        if float(telemetry.get("cpu_pct", 0.0)) >= 85.0 and "memory-leak" not in scores:
            scores["cpu-spike"] = scores.get("cpu-spike", 0) + 2
            matched_signals.setdefault("cpu-spike", []).append(f"telemetry.cpu_pct={telemetry['cpu_pct']}%")
        if int(telemetry.get("tls_valid", 1)) == 0:
            scores["ssl-expired"] = scores.get("ssl-expired", 0) + 2
            matched_signals.setdefault("ssl-expired", []).append("telemetry.tls_valid=0")
        if float(telemetry.get("error_rate_pct", 0.0)) >= 2.0 and "ssl-expired" not in scores and "failed-deploy" not in scores:
            scores["service-crash"] = scores.get("service-crash", 0) + 1
            matched_signals.setdefault("service-crash", []).append(f"telemetry.error_rate_pct={telemetry['error_rate_pct']}%")

        if not scores:
            return None, []
        best_key = max(scores, key=lambda k: scores[k])
        return best_key, matched_signals.get(best_key, [])

    def run_incident_pipeline(
        self,
        scenario_key: str,
        target_service: str | None = None,
        severity: str | None = None,
        require_human_approval: bool = True,
        simulate_validation_failure: bool = False,
        simulate_execution_failure: str | None = None,
        execution_timeout_seconds: float | None = None,
        execution_mode: str | None = None,
        prefix: str = "INC",
        actor: str = "Alex Kim",
        incident_id_override: str | None = None,
    ) -> dict[str, Any]:
        if scenario_key not in SCENARIO_PRESETS:
            raise UnsupportedScenarioError(f"Unsupported simulation scenario '{scenario_key}'")
        preset = SCENARIO_PRESETS[scenario_key]
        exec_mode = self._resolve_execution_mode(execution_mode)
        service = target_service or preset["default_service"]
        sev = severity or preset["default_severity"]
        inc_id = incident_id_override or self._next_incident_id(prefix)
        opened_at = utc_iso()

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

        steps = []
        blocked_step = None
        bypass_blocked_count = 0
        for s in preset["steps"]:
            step_title = s["title"].format(service=service)
            decision = self.policy.evaluate(
                agent_id="executor",
                tool_name=s["tool_name"],
                require_human_approval_for_high_risk=require_human_approval,
                execution_mode=exec_mode,
                isolated_test_mode=settings.isolated_test_mode,
            )
            if decision.bypass_blocked:
                bypass_blocked_count += 1
            if not decision.permitted or decision.requires_human_approval or blocked_step is not None:
                step_status = "Needs Approval" if decision.requires_human_approval else "Pending"
            else:
                step_status = "Auto-Approved"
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

        if bypass_blocked_count:
            self.audit.record_event(
                incident_id=inc_id,
                agent="Planner",
                event_type="Approval",
                risk_tier="High",
                details=f"Blocked client attempt to bypass high-risk human approval on {service}",
                actor=actor,
                result="Blocked",
                payload={"incident": inc_id, "service": service, "execution_mode": exec_mode, "bypass_blocked": True},
            )

        return self._finalize_incident_record(
            inc_id=inc_id,
            title=title,
            service=service,
            service_detail=f"{service} ({exec_mode} Cluster)",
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
            execution_mode=exec_mode,
            simulate_validation_failure=simulate_validation_failure,
            simulate_execution_failure=simulate_execution_failure,
            execution_timeout_seconds=execution_timeout_seconds,
            preset=preset,
            actor=actor,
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
        simulate_execution_failure: str | None = None,
        execution_timeout_seconds: float | None = None,
        execution_mode: str | None = None,
        alert_fingerprint: str | None = None,
        actor: str = "AlertWebhook",
        idempotency_owner_token: str | None = None,
    ) -> dict[str, Any]:
        """Ingest a custom alert/ticket and execute the evidence-grounded 6-agent pipeline."""
        if alert_fingerprint and idempotency_owner_token:
            assert_reservation_owner(fingerprint=alert_fingerprint, owner_token=idempotency_owner_token)
        exec_mode = self._resolve_execution_mode(execution_mode)
        inc_id = self._next_incident_id("INC")
        opened_at = utc_iso()
        alerts_list = [a.strip() for a in (raw_alerts or []) if a.strip()] or [title]
        raw_logs_clean = [ln.strip() for ln in (raw_logs or []) if ln.strip()]
        log_entries = [
            {
                "line": ln if "[" in ln else f"{utc_hms()[:8]} [{service}] WARN {ln}",
                "tone": "critical" if ("error" in ln.lower() or "fail" in ln.lower() or "panic" in ln.lower()) else "warning",
            }
            for ln in raw_logs_clean
        ] or [{"line": f"{utc_hms()[:8]} [{service}] WARN {alerts_list[0]}", "tone": "warning"}]

        telemetry = self.monitoring.record_alert_signal(
            service=service,
            raw_alerts=alerts_list,
            raw_logs=log_entries,
            scenario_hint=f"{title} {' '.join(raw_logs_clean)}",
        )
        related_tickets = self.ticketing.find_related_tickets(service, title)

        kb_query = f"{service} {title} {' '.join(alerts_list[:2])}"
        rag_res = self.rag.search(kb_query, top_k=3)
        kb_hits = [d["doc_id"] for d in rag_res["results"]]

        classified_key, evidence_signals = self._classify_incident_from_evidence(
            title=title,
            alerts_list=alerts_list,
            raw_logs=raw_logs_clean,
            telemetry=telemetry,
        )

        if classified_key is None:
            return self._escalate_unsupported_incident(
                inc_id=inc_id,
                title=title,
                service=service,
                severity=severity,
                opened_at=opened_at,
                kb_query=kb_query,
                kb_hits=kb_hits,
                rag_res=rag_res,
                related_tickets=related_tickets,
                logs=log_entries,
                execution_mode=exec_mode,
                alert_fingerprint=alert_fingerprint,
                actor=actor,
                idempotency_owner_token=idempotency_owner_token,
            )

        preset = SCENARIO_PRESETS[classified_key]
        fallback_plan = {
            "root_cause": preset["root_cause"],
            "hypotheses": preset["hypotheses"],
            "summary": (
                f"Evidence-based classification matched '{classified_key}' ({', '.join(evidence_signals[:3])}) "
                f"across {len(alerts_list)} alert(s) on {service} using {', '.join(kb_hits)}."
            ),
            "recommended_tools": [s["tool_name"] for s in preset["steps"]],
        }
        executor_tools = sorted(
            name for name, meta in TOOL_POLICY_CATALOG.items()
            if "executor" in meta.get("allowed_agents", [])
        )
        ai_plan = self.gemini.generate_json(
            system_prompt=(
                "You are the AegisOps Orchestrator & RCA engine. Given raw alerts, logs, telemetry, and retrieved KB runbooks, "
                "return strict JSON with keys: 'root_cause' (string), 'hypotheses' (list of 2-3 {title, confidence_pct}), "
                "'summary' (concise string), and 'recommended_tools' (ordered list of 2-3 remediation tool names chosen strictly from executor-permitted tools: "
                + ", ".join(executor_tools)
                + "; e.g. snapshot read-only first, then remediation tool matching the KB runbook)."
            ),
            user_prompt=json.dumps({
                "title": title,
                "service": service,
                "severity": severity,
                "classified_scenario": classified_key,
                "evidence_signals": evidence_signals,
                "alerts": alerts_list,
                "logs": log_entries,
                "telemetry": telemetry,
                "baseline_tools": fallback_plan["recommended_tools"],
                "kb_docs": [{"doc_id": d["doc_id"], "title": d["title"], "summary": d["summary"]} for d in rag_res["results"]],
            }),
            fallback=fallback_plan,
        )
        hypotheses = ai_plan.get("hypotheses") or fallback_plan["hypotheses"]

        raw_tools = ai_plan.get("recommended_tools") or fallback_plan["recommended_tools"]
        valid_tools = [t for t in raw_tools if t in executor_tools]
        if not valid_tools:
            valid_tools = fallback_plan["recommended_tools"]

        steps = []
        blocked_step = None
        bypass_blocked_count = 0
        for idx, tool_name in enumerate(valid_tools[:3], start=1):
            preset_step = preset["steps"][min(idx - 1, len(preset["steps"]) - 1)]
            decision = self.policy.evaluate(
                agent_id="executor",
                tool_name=tool_name,
                require_human_approval_for_high_risk=require_human_approval,
                execution_mode=exec_mode,
                isolated_test_mode=settings.isolated_test_mode,
            )
            if decision.bypass_blocked:
                bypass_blocked_count += 1
            if not decision.permitted or decision.requires_human_approval or blocked_step is not None:
                step_status = "Needs Approval" if decision.requires_human_approval else "Pending"
            else:
                step_status = "Auto-Approved"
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

        if bypass_blocked_count:
            self.audit.record_event(
                incident_id=inc_id,
                agent="Planner",
                event_type="Approval",
                risk_tier="High",
                details=f"Blocked client attempt to bypass high-risk human approval on {service}",
                actor=actor,
                result="Blocked",
                payload={"incident": inc_id, "service": service, "execution_mode": exec_mode, "bypass_blocked": True},
            )

        return self._finalize_incident_record(
            inc_id=inc_id,
            title=title,
            service=service,
            service_detail=f"{service} ({exec_mode} Telemetry)",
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
            execution_mode=exec_mode,
            alert_fingerprint=alert_fingerprint,
            simulate_validation_failure=simulate_validation_failure,
            simulate_execution_failure=simulate_execution_failure,
            execution_timeout_seconds=execution_timeout_seconds,
            preset=preset,
            actor=actor,
            idempotency_owner_token=idempotency_owner_token,
        )

    def _escalate_unsupported_incident(
        self,
        *,
        inc_id: str,
        title: str,
        service: str,
        severity: str,
        opened_at: str,
        kb_query: str,
        kb_hits: list[str],
        rag_res: dict[str, Any],
        related_tickets: list[dict[str, str]],
        logs: list[dict[str, str]],
        execution_mode: str,
        alert_fingerprint: str | None,
        actor: str,
        idempotency_owner_token: str | None = None,
    ) -> dict[str, Any]:
        ts_now = utc_hms()
        summary_text = (
            f"Unsupported or unclassified incident signal on {service}: insufficient evidence for safe automated "
            "classification or remediation. Escalated to on-call SRE without executing mutations."
        )
        hypotheses = [{"title": "Unclassified / unsupported incident signal (requires human triage)", "confidence_pct": 0}]
        pipeline = [
            {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
            {"name": "Triage", "status": "Completed", "tone": "primary"},
            {"name": "Investigation", "status": "Failed", "tone": "critical"},
            {"name": "Remediation Planner", "status": "Pending", "tone": "muted"},
            {"name": "Executor", "status": "Pending", "tone": "muted"},
            {"name": "Validation", "status": "Pending", "tone": "muted"},
        ]
        timeline = [
            ("Triage Agent", ts_now, f"Correlated incoming alert for {service}", f'correlate_alerts(service="{service}", window="15m")', f"→ grouped signals into {inc_id}", "primary"),
            ("Investigation Agent", ts_now, "No verified runbook or telemetry signature matched; refused speculative classification", f'search_knowledge_base(query="{kb_query[:60]}", top_k=3)', "→ insufficient evidence; safe escalation triggered", "critical"),
            ("Orchestrator", ts_now, "Escalated unsupported incident to on-call SRE without executing remediation", f'page_oncall(incident="{inc_id}", reason="unsupported_scenario")', "→ paged sre-primary", "critical"),
        ]
        evidence = {
            "logs": logs,
            "metrics": [
                {"label": "Affected Service", "value": service, "tone": "warning", "sub": f"Severity: {severity}"},
                {"label": "Classification", "value": "Unsupported / Unknown", "tone": "critical", "sub": "0% confidence"},
                {"label": "Execution Mode", "value": execution_mode, "tone": "normal", "sub": "No mutations run"},
            ],
            "tickets": related_tickets,
            "runbook": {
                "id": "UNCLASSIFIED",
                "title": "No Verified Runbook Match",
                "match": "0% match",
                "excerpt": summary_text,
            },
        }
        validation = {
            "badge": "Escalated — Unsupported Scenario",
            "description": summary_text,
            "checks": [],
        }

        tx_cm = immediate_tx() if (alert_fingerprint and idempotency_owner_token) else db_session()
        with tx_cm as conn:
            if alert_fingerprint and idempotency_owner_token:
                assert_and_complete_in_tx(
                    conn,
                    fingerprint=alert_fingerprint,
                    owner_token=idempotency_owner_token,
                    incident_id=inc_id,
                    now_iso=opened_at,
                )
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                    ttr_seconds, ttr_display, opened_at, opened_relative, date_bucket, resolved_at,
                    is_simulated, execution_mode, alert_fingerprint, summary_text, pipeline_json, evidence_json, validation_json
                ) VALUES (?, ?, ?, ?, ?, 'Escalated', 'Orchestrator', 'orchestrator', NULL, '—', ?, 'just now', '24h', NULL, 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    service,
                    f"{service} ({execution_mode} Telemetry)",
                    severity,
                    opened_at,
                    execution_mode,
                    alert_fingerprint,
                    summary_text,
                    json.dumps(pipeline),
                    json.dumps(evidence),
                    json.dumps(validation),
                ),
            )
            self._record_transition(conn, inc_id, None, "Investigating", "triage-01", "Alert ingested", opened_at)
            self._record_transition(conn, inc_id, "Investigating", "Escalated", "orchestrator", "Unsupported scenario; insufficient evidence", opened_at)
            for ag, t_s, msg, tc, to, tone in timeline:
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, ag, t_s, msg, tc, to, tone),
                )
            conn.execute(
                "INSERT INTO hypotheses (incident_id, rank, title, confidence_pct) VALUES (?, 1, ?, 0)",
                (inc_id, hypotheses[0]["title"]),
            )

        self.ticketing.page_oncall(inc_id, "Unsupported scenario escalated to on-call SRE")
        self._bump_agents([
            ("orchestrator", "WARN", f"Escalated unsupported incident {inc_id} ({service})"),
            ("triage", "INFO", f"Correlated incoming signal into {inc_id}"),
        ])
        self.audit.record_event(
            incident_id=inc_id,
            agent="Orchestrator",
            event_type="Decision",
            risk_tier="Medium",
            details=f"Escalated unsupported scenario on {service} without automated remediation",
            actor=actor,
            result="Blocked",
            payload={"incident": inc_id, "service": service, "classification": "unsupported", "execution_mode": execution_mode},
        )
        self._insert_notification(f"Unsupported incident {inc_id} escalated on {service}", inc_id, "critical")

        return {
            "incident_id": inc_id,
            "approval_id": None,
            "status": "Escalated",
            "classification": "unsupported",
            "execution_mode": execution_mode,
            "service": service,
            "severity": severity,
            "root_cause": "Unsupported / unclassified signal",
            "confidence_pct": 0,
            "kb_hits": kb_hits,
            "steps": [],
            "validation_passed": False,
            "transitions": ["Investigating", "Escalated"],
            "telemetry": self.monitoring.get_metrics(service),
            "preset": None,
        }

    def _execute_and_validate_steps(
        self,
        *,
        inc_id: str,
        service: str,
        opened_at: str,
        initial_status: str,
        steps_to_run: list[dict[str, Any]],
        validation_checks: list[dict[str, str]],
        execution_mode: str,
        actor: str,
        simulate_validation_failure: bool = False,
        simulate_execution_failure: str | None = None,
        simulate_execution_failure_step: int | None = None,
        execution_timeout_seconds: float | None = None,
        pause_for_approval_step: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Run approved remediation steps with strict state transitions, error/timeout handling, validation, and rollback."""
        transitions_traversed: list[str] = []
        now_hms = utc_hms()

        runnable_steps: list[dict[str, Any]] = []
        gate_step = pause_for_approval_step
        for st in steps_to_run:
            st_status = st.get("status")
            if st_status == "Needs Approval":
                if gate_step is None:
                    gate_step = st
                break
            if st_status in ("Approved", "Auto-Approved"):
                runnable_steps.append(st)
        steps_to_run = runnable_steps

        if not steps_to_run and gate_step is not None:
            return self._pause_for_approval(
                inc_id=inc_id,
                service=service,
                from_status=initial_status,
                gate_step=gate_step,
                execution_mode=execution_mode,
                actor=actor,
                executed_count=0,
                exec_outputs=[],
                transitions_traversed=transitions_traversed,
            )

        with db_session() as conn:
            exec_pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                {"name": "Executor", "status": "In Progress", "tone": "warning"},
                {"name": "Validation", "status": "Pending", "tone": "muted"},
            ]
            conn.execute(
                "UPDATE incidents SET status = 'Executing', assigned_agent = 'Executor', agent_short = 'executor-01', pipeline_json = ? WHERE id = ?",
                (json.dumps(exec_pipeline), inc_id),
            )
            self._record_transition(conn, inc_id, initial_status, "Executing", actor, "Starting remediation execution")
            transitions_traversed.append("Executing")

        try:
            self.automation.capture_snapshot(service, execution_mode=execution_mode)
        except Exception as exc:
            snapshot_error = str(exc)
            with db_session() as conn:
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Skipped' WHERE incident_id = ? AND status IN ('Pending', 'Approved', 'Auto-Approved', 'Needs Approval')",
                    (inc_id,),
                )
            self.audit.record_event(
                incident_id=inc_id,
                agent="Executor",
                event_type="Tool Call",
                risk_tier="High",
                details=f"Pre-execution snapshot failed on {service}: {snapshot_error}",
                actor=actor,
                result="Failed",
                payload={"incident": inc_id, "service": service, "error": snapshot_error, "execution_mode": execution_mode},
            )
            return self._handle_failure_and_rollback(
                inc_id=inc_id,
                service=service,
                opened_at=opened_at,
                from_status="Executing",
                failure_reason=f"Pre-execution snapshot failed on {service}: {snapshot_error}",
                executed_mutating_steps=[],
                validation_checks=validation_checks,
                execution_mode=execution_mode,
                actor=actor,
                transitions_traversed=transitions_traversed,
            )

        executed_steps: list[dict[str, Any]] = []
        attempted_mutating_steps: list[dict[str, Any]] = []
        completed_mutating_steps: list[dict[str, Any]] = []
        exec_outputs: list[str] = []
        execution_error: str | None = None
        failed_step_order: int | None = None
        target_fail_idx = (
            (simulate_execution_failure_step - 1)
            if simulate_execution_failure_step is not None
            else (len(steps_to_run) - 1)
        )

        for idx, st in enumerate(steps_to_run):
            step_order = st["step_order"]
            tool_name = st["tool_name"]
            meta = TOOL_POLICY_CATALOG.get(tool_name, {})
            is_read_only = bool(meta.get("read_only", False))

            with db_session() as conn:
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Executing' WHERE incident_id = ? AND step_order = ?",
                    (inc_id, step_order),
                )

            step_sim_err = simulate_execution_failure if (simulate_execution_failure and idx == target_fail_idx) else None
            step_timeout = 0.005 if step_sim_err == "timeout" else execution_timeout_seconds

            if not is_read_only:
                attempted_mutating_steps.append(st)

            try:
                res = self.automation.execute_tool(
                    tool_name,
                    service,
                    execution_mode=execution_mode,
                    timeout_seconds=step_timeout,
                    simulate_error=step_sim_err,
                )
                exec_outputs.append(res["output"])
                executed_steps.append(st)
                if not is_read_only:
                    completed_mutating_steps.append(st)
                with db_session() as conn:
                    conn.execute(
                        "UPDATE remediation_steps SET status = 'Executed' WHERE incident_id = ? AND step_order = ?",
                        (inc_id, step_order),
                    )
                self.audit.record_event(
                    incident_id=inc_id,
                    agent="Executor",
                    event_type="Tool Call",
                    risk_tier=st["risk_tier"],
                    details=f"Executed Step {step_order} ({tool_name}) on {service} [{execution_mode}]",
                    actor=actor,
                    result="Success",
                    payload={"incident": inc_id, "step": step_order, "tool": tool_name, "execution_mode": execution_mode},
                )
            except Exception as exc:
                execution_error = str(exc)
                failed_step_order = step_order
                with db_session() as conn:
                    conn.execute(
                        "UPDATE remediation_steps SET status = 'Failed' WHERE incident_id = ? AND step_order = ?",
                        (inc_id, step_order),
                    )
                    conn.execute(
                        "UPDATE remediation_steps SET status = 'Skipped' WHERE incident_id = ? AND step_order > ? AND status IN ('Pending', 'Approved', 'Auto-Approved', 'Needs Approval')",
                        (inc_id, step_order),
                    )
                self.audit.record_event(
                    incident_id=inc_id,
                    agent="Executor",
                    event_type="Tool Call",
                    risk_tier=st["risk_tier"],
                    details=f"Step {step_order} ({tool_name}) failed on {service}: {execution_error}",
                    actor=actor,
                    result="Failed",
                    payload={"incident": inc_id, "step": step_order, "tool": tool_name, "error": execution_error, "execution_mode": execution_mode},
                )
                break

        if execution_error is not None:
            return self._handle_failure_and_rollback(
                inc_id=inc_id,
                service=service,
                opened_at=opened_at,
                from_status="Executing",
                failure_reason=f"Execution failure at Step {failed_step_order}: {execution_error}",
                executed_mutating_steps=completed_mutating_steps,
                attempted_mutating_steps=attempted_mutating_steps,
                validation_checks=validation_checks,
                execution_mode=execution_mode,
                actor=actor,
                transitions_traversed=transitions_traversed,
            )

        if gate_step is not None:
            return self._pause_for_approval(
                inc_id=inc_id,
                service=service,
                from_status="Executing",
                gate_step=gate_step,
                execution_mode=execution_mode,
                actor=actor,
                executed_count=len(executed_steps),
                exec_outputs=exec_outputs,
                transitions_traversed=transitions_traversed,
            )

        with db_session() as conn:
            val_pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                {"name": "Executor", "status": "Completed", "tone": "primary"},
                {"name": "Validation", "status": "In Progress", "tone": "warning"},
            ]
            conn.execute(
                "UPDATE incidents SET status = 'Validating', assigned_agent = 'Validation & Reporting', agent_short = 'validator-01', pipeline_json = ? WHERE id = ?",
                (json.dumps(val_pipeline), inc_id),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inc_id, "Executor", now_hms, f"Executed {len(executed_steps)} remediation step(s) [{execution_mode}]", f'execute_plan(incident="{inc_id}", steps={len(executed_steps)})', f"→ {'; '.join(exec_outputs)}", "primary"),
            )
            self._record_transition(conn, inc_id, "Executing", "Validating", "validator-01", "All execution steps succeeded; running health probes")
            transitions_traversed.append("Validating")

        try:
            probe = self.monitoring.health_probe(service, force_fail=simulate_validation_failure)
        except Exception as exc:
            return self._handle_failure_and_rollback(
                inc_id=inc_id,
                service=service,
                opened_at=opened_at,
                from_status="Validating",
                failure_reason=f"Health probe error on {service}: {exc}",
                executed_mutating_steps=completed_mutating_steps,
                attempted_mutating_steps=attempted_mutating_steps,
                validation_checks=validation_checks,
                execution_mode=execution_mode,
                actor=actor,
                transitions_traversed=transitions_traversed,
            )
        if not probe["healthy"]:
            return self._handle_failure_and_rollback(
                inc_id=inc_id,
                service=service,
                opened_at=opened_at,
                from_status="Validating",
                failure_reason=probe["reason"],
                executed_mutating_steps=completed_mutating_steps,
                attempted_mutating_steps=attempted_mutating_steps,
                validation_checks=validation_checks,
                execution_mode=execution_mode,
                actor=actor,
                transitions_traversed=transitions_traversed,
            )

        resolved_at = utc_iso()
        ttr_sec, ttr_disp = _compute_elapsed_ttr(opened_at, resolved_at)
        done_pipeline = [
            {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
            {"name": "Triage", "status": "Completed", "tone": "primary"},
            {"name": "Investigation", "status": "Completed", "tone": "primary"},
            {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
            {"name": "Executor", "status": "Completed", "tone": "primary"},
            {"name": "Validation", "status": "Completed", "tone": "primary"},
        ]
        validation_obj = {
            "badge": "Verified Recovered",
            "description": probe["reason"],
            "checks": validation_checks,
        }
        with db_session() as conn:
            conn.execute(
                """
                UPDATE incidents
                SET status = 'Resolved', assigned_agent = 'Validation & Reporting', agent_short = 'validator-01',
                    ttr_seconds = ?, ttr_display = ?, resolved_at = ?, pipeline_json = ?, validation_json = ?
                WHERE id = ?
                """,
                (ttr_sec, ttr_disp, resolved_at, json.dumps(done_pipeline), json.dumps(validation_obj), inc_id),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inc_id, "Validation & Reporting", utc_hms(), "Verified post-fix health probes and SLO recovery", f'slo_verify(service="{service}")', f"→ {probe['reason']}", "primary"),
            )
            self._record_transition(conn, inc_id, "Validating", "Resolved", "validator-01", probe["reason"], resolved_at)
            transitions_traversed.append("Resolved")

        self._mark_incident_notifications_read(inc_id)
        self._bump_agents([
            ("executor", "INFO", f"Executed {len(executed_steps)} step(s) on {service} ({inc_id})"),
            ("validation", "INFO", f"SLO probe on {service}: PASS"),
        ])
        self.audit.record_event(
            incident_id=inc_id,
            agent="Validation",
            event_type="Outcome",
            risk_tier="Low",
            details=f"Verified recovery for {inc_id} on {service} in {ttr_disp}",
            actor="validator-01",
            result="Success",
            payload={"incident": inc_id, "service": service, "status": "RESOLVED", "ttr_seconds": ttr_sec, "execution_mode": execution_mode},
        )
        self._insert_notification(f"Resolved {inc_id} on {service} ({ttr_disp})", inc_id, "primary")

        return {
            "status": "Resolved",
            "validation_passed": True,
            "ttr_seconds": ttr_sec,
            "ttr_display": ttr_disp,
            "transitions": transitions_traversed,
        }

    def _pause_for_approval(
        self,
        *,
        inc_id: str,
        service: str,
        from_status: str,
        gate_step: dict[str, Any],
        execution_mode: str,
        actor: str,
        executed_count: int,
        exec_outputs: list[str],
        transitions_traversed: list[str],
    ) -> dict[str, Any]:
        """Create/reuse the next approval gate record and pause incident execution."""
        now_iso = utc_iso()
        now_hms = utc_hms()
        step_order = gate_step["step_order"]
        risk_tier = gate_step["risk_tier"] if gate_step.get("risk_tier") in ("Medium", "High") else "High"

        pipeline = [
            {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
            {"name": "Triage", "status": "Completed", "tone": "primary"},
            {"name": "Investigation", "status": "Completed", "tone": "primary"},
            {"name": "Remediation Planner", "status": "Awaiting Approval", "tone": "warning"},
            {"name": "Executor", "status": "Completed" if executed_count else "Pending", "tone": "primary" if executed_count else "muted"},
            {"name": "Validation", "status": "Pending", "tone": "muted"},
        ]

        with db_session() as conn:
            existing_apr = conn.execute(
                """
                SELECT id FROM approvals
                WHERE incident_id = ? AND step_order = ? AND status IN ('Pending', 'Evidence Requested')
                ORDER BY requested_at DESC LIMIT 1
                """,
                (inc_id, step_order),
            ).fetchone()
            if existing_apr:
                next_approval_id = existing_apr["id"]
            else:
                inc_suffix = inc_id.split("-", 1)[1] if "-" in inc_id else inc_id
                base_id = f"APR-{inc_suffix}-{step_order}"
                next_approval_id = base_id
                suffix = 2
                while conn.execute("SELECT 1 FROM approvals WHERE id = ?", (next_approval_id,)).fetchone():
                    next_approval_id = f"{base_id}-{suffix}"
                    suffix += 1
                conn.execute(
                    """
                    INSERT INTO approvals (
                        id, incident_id, step_order, risk_tier, agent_short, title, rationale,
                        expected_impact, rollback_plan, requested_at, requested_rel, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_approval_id,
                        inc_id,
                        step_order,
                        risk_tier,
                        "planner-01",
                        gate_step["title"],
                        gate_step.get("policy_label") or "Needs human approval",
                        f"Awaiting operator approval before running {gate_step['tool_name']} on {service}",
                        gate_step.get("rollback_spec") or "See step rollback specification",
                        now_iso,
                        "Just now",
                        "Pending",
                    ),
                )

            conn.execute(
                "UPDATE incidents SET status = 'Awaiting Approval', assigned_agent = 'Remediation Planner', agent_short = 'planner-01', pipeline_json = ? WHERE id = ?",
                (json.dumps(pipeline), inc_id),
            )
            if executed_count:
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Executor", now_hms, f"Executed {executed_count} approved step(s) [{execution_mode}] before next gate", f'execute_plan(incident="{inc_id}", steps={executed_count})', f"→ {'; '.join(exec_outputs)}", "primary"),
                )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inc_id, "Remediation Planner", now_hms, f"Paused before Step {step_order} ({gate_step['tool_name']}); awaiting human approval", f'request_human_approval(incident="{inc_id}", tool="{gate_step["tool_name"]}", risk="{risk_tier}")', f"→ approval {next_approval_id} pending", "warning"),
            )
            self._record_transition(conn, inc_id, from_status, "Awaiting Approval", "planner-01", f"Paused at Step {step_order} ({gate_step['tool_name']})", now_iso)
            transitions_traversed.append("Awaiting Approval")

        self._bump_agents([
            ("planner", "WARN", f"Paused {inc_id} at Step {step_order} awaiting approval"),
        ])
        self.audit.record_event(
            incident_id=inc_id,
            agent="Planner",
            event_type="Approval",
            risk_tier=risk_tier,
            details=f"Requested operator sign-off for Step {step_order} ({gate_step['tool_name']}) on {service}",
            actor="planner-01",
            result="Blocked",
            payload={
                "incident": inc_id,
                "approval_id": next_approval_id,
                "step": step_order,
                "policy": settings.policy_version,
                "tool": gate_step["tool_name"],
                "risk_tier": risk_tier.upper(),
                "status": "AWAITING_HUMAN_APPROVAL",
                "execution_mode": execution_mode,
            },
        )
        self._insert_notification(f"{risk_tier}-risk action awaiting approval on {service}", inc_id, "warning")

        return {
            "status": "Awaiting Approval",
            "approval_id": next_approval_id,
            "validation_passed": False,
            "ttr_seconds": None,
            "ttr_display": "—",
            "transitions": transitions_traversed,
        }

    def _handle_failure_and_rollback(
        self,
        *,
        inc_id: str,
        service: str,
        opened_at: str,
        from_status: str,
        failure_reason: str,
        executed_mutating_steps: list[dict[str, Any]],
        validation_checks: list[dict[str, str]],
        execution_mode: str,
        actor: str,
        transitions_traversed: list[str],
        attempted_mutating_steps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        now_iso = utc_iso()
        now_hms = utc_hms()
        ttr_sec, ttr_disp = _compute_elapsed_ttr(opened_at, now_iso)

        with db_session() as conn:
            self._record_transition(conn, inc_id, from_status, "Failed", actor, failure_reason, now_iso)
            transitions_traversed.append("Failed")
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (inc_id, "Validation & Reporting" if from_status == "Validating" else "Executor", now_hms, f"{from_status} failed: {failure_reason}", f'health_probe(service="{service}")' if from_status == "Validating" else f'execute_plan(incident="{inc_id}")', f"→ {failure_reason}", "critical"),
            )

        attempted = attempted_mutating_steps if attempted_mutating_steps is not None else executed_mutating_steps
        failed_attempted_steps = [
            st for st in attempted
            if st not in executed_mutating_steps
        ]
        failed_step_drifted = False
        if failed_attempted_steps and execution_mode != "LIVE":
            try:
                failed_step_drifted = self.automation.has_state_drift(service, execution_mode=execution_mode)
            except Exception:
                failed_step_drifted = True

        steps_to_reconcile = list(executed_mutating_steps)
        if failed_step_drifted:
            steps_to_reconcile.extend(failed_attempted_steps)

        can_rollback = bool(steps_to_reconcile) and all(
            self.automation.has_verified_rollback(service, st, execution_mode=execution_mode)
            for st in steps_to_reconcile
        )

        rollback_restored = False
        rollback_error: str | None = None
        if can_rollback:
            try:
                rb_res = self.automation.rollback_service(service, execution_mode=execution_mode)
                rollback_restored = bool(rb_res.get("restored"))
            except Exception as exc:
                rollback_error = str(exc)

        if can_rollback and rollback_restored:
            final_status = "Rolled Back"
            pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                {"name": "Executor", "status": "Rolled Back", "tone": "critical"},
                {"name": "Validation", "status": "Failed", "tone": "critical"},
            ]
            validation_obj = {
                "badge": "Validation Failed — Rolled Back",
                "description": f"{failure_reason}. Pre-change state restored automatically.",
                "checks": validation_checks,
            }
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'Rolled Back', assigned_agent = 'Executor', agent_short = 'executor-01',
                        ttr_seconds = ?, ttr_display = ?, resolved_at = ?, pipeline_json = ?, validation_json = ?
                    WHERE id = ?
                    """,
                    (ttr_sec, ttr_disp, now_iso, json.dumps(pipeline), json.dumps(validation_obj), inc_id),
                )
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Rolled Back' WHERE incident_id = ? AND status IN ('Executed', 'Auto-Approved')",
                    (inc_id,),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Executor", utc_hms(), "Restored pre-change snapshot and paged on-call SRE", f'rollback_service(service="{service}")', "→ snapshot restored cleanly; paged sre-primary", "critical"),
                )
                self._record_transition(conn, inc_id, "Failed", "Rolled Back", "executor-01", "Verified rollback restored pre-change snapshot", now_iso)
                transitions_traversed.append("Rolled Back")

            self.ticketing.page_oncall(inc_id, failure_reason)
            self._bump_agents([
                ("executor", "ROLLBACK", f"Rolled back {service} after failure ({inc_id})"),
                ("validation", "ROLLBACK", f"Validation/execution failed on {service} -> ROLLED BACK"),
            ])
            self.audit.record_event(
                incident_id=inc_id,
                agent="Validation",
                event_type="Outcome",
                risk_tier="High",
                details=f"{failure_reason}; auto-rolled back & paged SRE",
                actor="validator-01",
                result="Failed",
                payload={
                    "incident": inc_id,
                    "service": service,
                    "status": "ROLLED_BACK",
                    "reason": failure_reason,
                    "execution_mode": execution_mode,
                    "attempted_mutating_steps": [st["step_order"] for st in attempted],
                    "completed_mutating_steps": [st["step_order"] for st in executed_mutating_steps],
                    "reconciled_steps": [st["step_order"] for st in steps_to_reconcile],
                    "failed_step_drifted": failed_step_drifted,
                },
            )
            self._insert_notification(f"Auto-rollback triggered on {service} ({inc_id})", inc_id, "critical")
        else:
            final_status = "Escalated"
            esc_reason = rollback_error or (
                "No verified rollback procedure available" if not can_rollback else "Rollback verification failed"
            )
            pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                {"name": "Executor", "status": "Failed", "tone": "critical"},
                {"name": "Validation", "status": "Failed" if from_status == "Validating" else "Pending", "tone": "critical" if from_status == "Validating" else "muted"},
            ]
            validation_obj = {
                "badge": "Failed — Escalated to On-Call SRE",
                "description": f"{failure_reason}. Safe escalation triggered ({esc_reason}).",
                "checks": validation_checks,
            }
            with db_session() as conn:
                conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'Escalated', assigned_agent = 'Orchestrator', agent_short = 'orchestrator',
                        ttr_seconds = ?, ttr_display = ?, pipeline_json = ?, validation_json = ?
                    WHERE id = ?
                    """,
                    (ttr_sec, ttr_disp, json.dumps(pipeline), json.dumps(validation_obj), inc_id),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Orchestrator", utc_hms(), f"Safe escalation triggered ({esc_reason}); paged on-call SRE.", f'page_oncall(incident="{inc_id}")', "→ paged sre-primary", "critical"),
                )
                self._record_transition(conn, inc_id, "Failed", "Escalated", "orchestrator", f"{failure_reason} ({esc_reason})", now_iso)
                transitions_traversed.append("Escalated")

            self.ticketing.page_oncall(inc_id, f"{failure_reason} ({esc_reason})")
            self._bump_agents([
                ("orchestrator", "WARN", f"Escalated {inc_id} after failure ({esc_reason})"),
            ])
            self.audit.record_event(
                incident_id=inc_id,
                agent="Orchestrator",
                event_type="Outcome",
                risk_tier="High",
                details=f"{failure_reason}; escalated safely ({esc_reason})",
                actor="orchestrator",
                result="Failed",
                payload={
                    "incident": inc_id,
                    "service": service,
                    "status": "ESCALATED",
                    "reason": failure_reason,
                    "escalation_reason": esc_reason,
                    "execution_mode": execution_mode,
                    "attempted_mutating_steps": [st["step_order"] for st in attempted],
                    "completed_mutating_steps": [st["step_order"] for st in executed_mutating_steps],
                    "reconciled_steps": [st["step_order"] for st in steps_to_reconcile],
                    "failed_step_drifted": failed_step_drifted,
                },
            )
            self._insert_notification(f"Escalated {inc_id} on {service} after failure", inc_id, "critical")

        return {
            "status": final_status,
            "validation_passed": False,
            "ttr_seconds": ttr_sec,
            "ttr_display": ttr_disp,
            "transitions": transitions_traversed,
        }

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
        execution_mode: str = "DEMO",
        alert_fingerprint: str | None = None,
        simulate_validation_failure: bool = False,
        simulate_execution_failure: str | None = None,
        execution_timeout_seconds: float | None = None,
        preset: dict[str, Any] | None = None,
        actor: str = "simulator-lab",
        idempotency_owner_token: str | None = None,
    ) -> dict[str, Any]:
        ts_now = utc_hms()
        timeline: list[tuple[str, str, str, str, str, str]] = [
            ("Triage Agent", ts_now, f"Correlated alerts and telemetry signals for {service}", f'correlate_alerts(service="{service}", window="15m")', f"→ grouped signals into {inc_id}", "primary"),
            ("Investigation Agent", ts_now, f"Retrieved {len(kb_hits)} KB docs and ranked root-cause hypotheses", f'search_knowledge_base(query="{kb_query[:60]}", top_k=3)', f"→ matched {kb_hits}; top hypothesis {hypotheses[0]['confidence_pct']}%", "primary"),
        ]

        if blocked_step:
            initial_status = "Awaiting Approval"
            assigned_agent = "Remediation Planner"
            agent_short = "planner-01"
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
            initial_status = "Investigating"
            assigned_agent = "Remediation Planner"
            agent_short = "planner-01"
            pipeline = [
                {"name": "Orchestrator", "status": "Completed", "tone": "primary"},
                {"name": "Triage", "status": "Completed", "tone": "primary"},
                {"name": "Investigation", "status": "Completed", "tone": "primary"},
                {"name": "Remediation Planner", "status": "Completed", "tone": "primary"},
                {"name": "Executor", "status": "Pending", "tone": "muted"},
                {"name": "Validation", "status": "Pending", "tone": "muted"},
            ]
            validation = {
                "badge": "Pending Execution",
                "description": "Executing approved remediation steps and post-execution health checks.",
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
            "execution_options": {
                "execution_mode": execution_mode,
                "simulate_validation_failure": simulate_validation_failure,
                "simulate_execution_failure": simulate_execution_failure,
                "execution_timeout_seconds": execution_timeout_seconds,
            },
        }

        tx_cm = immediate_tx() if (alert_fingerprint and idempotency_owner_token) else db_session()
        with tx_cm as conn:
            if alert_fingerprint and idempotency_owner_token:
                assert_and_complete_in_tx(
                    conn,
                    fingerprint=alert_fingerprint,
                    owner_token=idempotency_owner_token,
                    incident_id=inc_id,
                    now_iso=opened_at,
                )
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                    ttr_seconds, ttr_display, opened_at, opened_relative, date_bucket, resolved_at,
                    is_simulated, execution_mode, alert_fingerprint, summary_text, pipeline_json, evidence_json, validation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, '—', ?, 'just now', '24h', NULL, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title,
                    service,
                    service_detail,
                    severity,
                    initial_status,
                    assigned_agent,
                    agent_short,
                    opened_at,
                    is_simulated,
                    execution_mode,
                    alert_fingerprint,
                    summary_text,
                    json.dumps(pipeline),
                    json.dumps(evidence),
                    json.dumps(validation),
                ),
            )
            self._record_transition(conn, inc_id, None, "Investigating", "triage-01", "Incident opened", opened_at)
            if blocked_step:
                self._record_transition(conn, inc_id, "Investigating", "Awaiting Approval", "planner-01", f"Paused at Step {blocked_step['step_order']} ({blocked_step['tool_name']})", opened_at)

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

        self._bump_agents([
            ("orchestrator", "INFO", f"Dispatched multi-agent workflow for {inc_id} ({service}) [{execution_mode}]"),
            ("triage", "INFO", f"Correlated incoming signals into {inc_id} ({severity})"),
            ("investigation", "INFO", f"RAG grounded {kb_hits[:2]} for {root_cause}"),
            ("planner", "WARN" if blocked_step else "INFO", f"Planned {len(steps)} steps for {inc_id}"),
        ])

        self.audit.record_event(
            incident_id=inc_id,
            agent="Triage",
            event_type="Evidence",
            risk_tier="Low",
            details=f"Correlated signals on {service} ({severity}) [{execution_mode}]",
            actor="triage-01",
            result="Success",
            payload={"incident": inc_id, "service": service, "kb_hits": kb_hits, "source": actor, "execution_mode": execution_mode},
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
                payload={"incident": inc_id, "policy": settings.policy_version, "tool": blocked_step["tool_name"], "risk_tier": blocked_step["risk_tier"].upper(), "status": "AWAITING_HUMAN_APPROVAL", "execution_mode": execution_mode},
            )
            self._insert_notification(f"{blocked_step['risk_tier']}-risk action awaiting approval on {service}", inc_id, "warning")
            return {
                "incident_id": inc_id,
                "approval_id": approval_id,
                "status": "Awaiting Approval",
                "execution_mode": execution_mode,
                "service": service,
                "severity": severity,
                "root_cause": root_cause,
                "confidence_pct": hypotheses[0]["confidence_pct"],
                "kb_hits": kb_hits,
                "steps": steps,
                "validation_passed": False,
                "transitions": ["Investigating", "Awaiting Approval"],
                "telemetry": self.monitoring.get_metrics(service),
                "preset": preset,
            }

        exec_outcome = self._execute_and_validate_steps(
            inc_id=inc_id,
            service=service,
            opened_at=opened_at,
            initial_status="Investigating",
            steps_to_run=steps,
            validation_checks=validation_checks,
            execution_mode=execution_mode,
            actor=actor,
            simulate_validation_failure=simulate_validation_failure,
            simulate_execution_failure=simulate_execution_failure,
            execution_timeout_seconds=execution_timeout_seconds,
        )
        with db_session() as conn:
            step_rows = conn.execute(
                "SELECT step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
                (inc_id,),
            ).fetchall()

        return {
            "incident_id": inc_id,
            "approval_id": None,
            "status": exec_outcome["status"],
            "execution_mode": execution_mode,
            "service": service,
            "severity": severity,
            "root_cause": root_cause,
            "confidence_pct": hypotheses[0]["confidence_pct"],
            "kb_hits": kb_hits,
            "steps": [dict(r) for r in step_rows],
            "validation_passed": exec_outcome["validation_passed"],
            "ttr_seconds": exec_outcome["ttr_seconds"],
            "ttr_display": exec_outcome["ttr_display"],
            "transitions": ["Investigating", *exec_outcome["transitions"]],
            "telemetry": self.monitoring.get_metrics(service),
            "preset": preset,
        }

    def decide_approval(
        self,
        approval_id: str,
        action: str,
        actor: str = "Alex Kim",
        note: str = "",
        simulate_validation_failure: bool | None = None,
        simulate_execution_failure: str | None = None,
        execution_timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        with immediate_tx() as conn:
            row = conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if not row:
                raise ValueError(f"Approval {approval_id} not found")
            apr = dict(row)
            if apr["status"] not in ("Pending", "Evidence Requested"):
                raise ConflictError(f"Approval {approval_id} already decided with status '{apr['status']}'")

            inc_id = apr["incident_id"]
            inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            if not inc_row:
                raise ValueError(f"Incident {inc_id} not found")
            inc = dict(inc_row)
            if inc["status"] != "Awaiting Approval":
                raise ConflictError(f"Incident {inc_id} is in '{inc['status']}' state and cannot accept approval decisions")

            now_iso = utc_iso()
            now_hms = utc_hms()

            if action == "approve":
                service_name = inc["service"]
                exec_mode = self._resolve_execution_mode(inc.get("execution_mode") or settings.execution_mode)
                ev_json = json.loads(inc.get("evidence_json") or "{}")
                val_json = json.loads(inc.get("validation_json") or "{}")
                exec_opts = ev_json.get("execution_options") or {}
                sim_val_fail = (
                    simulate_validation_failure
                    if simulate_validation_failure is not None
                    else bool(exec_opts.get("simulate_validation_failure", False))
                )
                sim_exec_fail = (
                    simulate_execution_failure
                    if simulate_execution_failure is not None
                    else exec_opts.get("simulate_execution_failure")
                )
                timeout_s = (
                    execution_timeout_seconds
                    if execution_timeout_seconds is not None
                    else exec_opts.get("execution_timeout_seconds")
                )

                apr_cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'Approved', decided_by = ?, decision_note = ?, decided_at = ?
                    WHERE id = ? AND status IN ('Pending', 'Evidence Requested')
                    """,
                    (actor, note or "Operator approved remediation", now_iso, approval_id),
                )
                if apr_cur.rowcount != 1:
                    raise ConflictError(f"Approval {approval_id} already decided or no longer pending")
                inc_cur = conn.execute(
                    "UPDATE incidents SET status = 'Approved' WHERE id = ? AND status = 'Awaiting Approval'",
                    (inc_id,),
                )
                if inc_cur.rowcount != 1:
                    raise ConflictError(f"Incident {inc_id} is no longer awaiting approval")
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Approved' WHERE incident_id = ? AND step_order = ?",
                    (inc_id, apr["step_order"]),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Remediation Planner", now_hms, f"Operator {actor} approved Step {apr['step_order']} ({apr['title']}).", f'approve_step(approval="{approval_id}", actor="{actor}")', "→ approved; dispatching Executor", "primary"),
                )
                self._record_transition(conn, inc_id, "Awaiting Approval", "Approved", actor, note or "Operator approved remediation", now_iso)

                step_rows = conn.execute(
                    "SELECT step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status FROM remediation_steps WHERE incident_id = ? AND status IN ('Approved', 'Auto-Approved', 'Needs Approval') ORDER BY step_order ASC",
                    (inc_id,),
                ).fetchall()
                steps_to_run: list[dict[str, Any]] = []
                next_gate_step: dict[str, Any] | None = None
                for r in step_rows:
                    step = dict(r)
                    if step["status"] == "Needs Approval":
                        next_gate_step = step
                        break
                    steps_to_run.append(step)
                outcome_action = "approve"

            elif action == "reject":
                apr_cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'Rejected', decided_by = ?, decision_note = ?, decided_at = ?
                    WHERE id = ? AND status IN ('Pending', 'Evidence Requested')
                    """,
                    (actor, note or "Operator rejected high-risk action", now_iso, approval_id),
                )
                if apr_cur.rowcount != 1:
                    raise ConflictError(f"Approval {approval_id} already decided or no longer pending")
                inc_cur = conn.execute(
                    "UPDATE incidents SET status = 'Escalated', assigned_agent = 'Orchestrator', agent_short = 'orchestrator' WHERE id = ? AND status = 'Awaiting Approval'",
                    (inc_id,),
                )
                if inc_cur.rowcount != 1:
                    raise ConflictError(f"Incident {inc_id} is no longer awaiting approval")
                conn.execute(
                    "UPDATE remediation_steps SET status = 'Rejected' WHERE incident_id = ? AND step_order = ?",
                    (inc_id, apr["step_order"]),
                )
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Orchestrator", now_hms, f"Operator {actor} rejected Step {apr['step_order']}; incident escalated to on-call.", f'escalate_rejected_step(approval="{approval_id}", actor="{actor}")', "→ halted execution; escalated to on-call SRE", "critical"),
                )
                self._record_transition(conn, inc_id, "Awaiting Approval", "Escalated", actor, note or "Operator rejected gated step", now_iso)
                outcome_action = "reject"

            else:
                apr_cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'Evidence Requested', decision_note = ?
                    WHERE id = ? AND status IN ('Pending', 'Evidence Requested')
                    """,
                    (note or "Operator requested additional diagnostic telemetry", approval_id),
                )
                if apr_cur.rowcount != 1:
                    raise ConflictError(f"Approval {approval_id} already decided or no longer pending")
                conn.execute(
                    "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (inc_id, "Investigation Agent", now_hms, f"Operator {actor} requested additional evidence before approval.", f'collect_extra_telemetry(incident="{inc_id}")', "→ attached fresh iostat & pg_stat_activity snapshot", "primary"),
                )
                outcome_action = "request_evidence"

        if outcome_action == "approve":
            approval_audit = self.audit.record_event(
                incident_id=inc_id,
                agent="Executor",
                event_type="Approval",
                risk_tier=apr["risk_tier"],
                details=f"Approved remediation step: {apr['title']}" + (f" ({note})" if note else ""),
                actor=actor,
                result="Success",
                payload={"approval_id": approval_id, "incident": inc_id, "decision": "APPROVED", "actor": actor, "note": note, "execution_mode": exec_mode},
            )
            exec_outcome = self._execute_and_validate_steps(
                inc_id=inc_id,
                service=service_name,
                opened_at=inc["opened_at"],
                initial_status="Approved",
                steps_to_run=steps_to_run,
                validation_checks=val_json.get("checks", []),
                execution_mode=exec_mode,
                actor=actor,
                simulate_validation_failure=sim_val_fail,
                simulate_execution_failure=sim_exec_fail,
                execution_timeout_seconds=timeout_s,
                pause_for_approval_step=next_gate_step,
            )
            result = {
                "approval_id": approval_id,
                "incident_id": inc_id,
                "status": "Approved",
                "incident_status": exec_outcome["status"],
                "validation_passed": exec_outcome["validation_passed"],
                "ttr_seconds": exec_outcome["ttr_seconds"],
                "ttr_display": exec_outcome["ttr_display"],
                "transitions": ["Awaiting Approval", "Approved", *exec_outcome["transitions"]],
                "audit": approval_audit,
            }
            if exec_outcome.get("approval_id"):
                result["next_approval_id"] = exec_outcome["approval_id"]
            return result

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
            return {
                "approval_id": approval_id,
                "incident_id": inc_id,
                "status": "Rejected",
                "incident_status": "Escalated",
                "transitions": ["Awaiting Approval", "Escalated"],
                "audit": audit_res,
            }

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
            row = conn.execute("SELECT id, status FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise ValueError(f"Incident {incident_id} not found")
            prev_status = row["status"]
            conn.execute(
                "UPDATE incidents SET status = 'Escalated', assigned_agent = 'Orchestrator', agent_short = 'orchestrator' WHERE id = ?",
                (incident_id,),
            )
            conn.execute(
                "UPDATE approvals SET status = 'Rejected', decided_by = ?, decision_note = 'Escalated to on-call' WHERE incident_id = ? AND status IN ('Pending', 'Evidence Requested')",
                (actor, incident_id),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, "Orchestrator", utc_hms(), f"Incident manually escalated to on-call SRE by {actor}.", f'page_oncall(incident="{incident_id}")', "→ paged sre-primary", "critical"),
            )
            self._record_transition(conn, incident_id, prev_status, "Escalated", actor, "Manual escalation to on-call SRE")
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
            row = conn.execute("SELECT id, service, status, execution_mode FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise ValueError(f"Incident {incident_id} not found")
            svc_name = row["service"]
            prev_status = row["status"]
            exec_mode = self._resolve_execution_mode(row["execution_mode"] or settings.execution_mode)
            step_rows = conn.execute(
                "SELECT step_order, tool_name, rollback_spec, status FROM remediation_steps WHERE incident_id = ?",
                (incident_id,),
            ).fetchall()

        mutating_steps = [
            dict(r)
            for r in step_rows
            if not TOOL_POLICY_CATALOG.get(r["tool_name"], {}).get("read_only", False)
            and r["status"] in ("Executed", "Auto-Approved", "Approved", "Needs Approval")
        ]
        if step_rows:
            has_verified = bool(mutating_steps) and all(
                self.automation.has_verified_rollback(svc_name, st, execution_mode=exec_mode)
                for st in mutating_steps
            )
        else:
            # Historical seeded incidents without step rows may be rolled back only if already executed/resolved
            has_verified = prev_status in ("Resolved", "Validating", "Executing") and exec_mode != "LIVE"

        if not has_verified:
            esc = self.escalate_incident(incident_id, actor=actor)
            self.audit.record_event(
                incident_id=incident_id,
                agent="Executor",
                event_type="Decision",
                risk_tier="High",
                details=f"No verified rollback procedure exists for {incident_id}; escalated safely to on-call SRE",
                actor=actor,
                result="Blocked",
                payload={"incident": incident_id, "reason": "NO_VERIFIED_ROLLBACK", "execution_mode": exec_mode},
            )
            return esc

        try:
            rb_res = self.automation.rollback_service(svc_name, execution_mode=exec_mode)
            if step_rows and not rb_res.get("restored"):
                raise RuntimeError("Rollback verification did not confirm baseline restoration")
        except Exception as exc:
            self.escalate_incident(incident_id, actor=actor)
            raise RuntimeError(f"Rollback failed for {incident_id}; escalated to on-call SRE: {exc}") from exc

        with db_session() as conn:
            conn.execute(
                "UPDATE incidents SET status = 'Rolled Back', assigned_agent = 'Executor', agent_short = 'executor-01' WHERE id = ?",
                (incident_id,),
            )
            conn.execute(
                "UPDATE remediation_steps SET status = 'Rolled Back' WHERE incident_id = ? AND status IN ('Executed', 'Auto-Approved', 'Approved')",
                (incident_id,),
            )
            conn.execute(
                "INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (incident_id, "Executor", utc_hms(), f"Rollback executed by {actor}; pre-change snapshot restored.", f'execute_rollback(incident="{incident_id}")', "→ baseline state verified", "critical"),
            )
            self._record_transition(conn, incident_id, prev_status, "Rolled Back", actor, "Manual rollback executed")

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
            payload={"incident": incident_id, "rolled_back_by": actor, "execution_mode": exec_mode},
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
