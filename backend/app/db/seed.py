import json
from backend.app.db.database import compute_event_hash, db_session, init_db


def _default_pipeline(stage_states: list[tuple[str, str, str]]) -> str:
    return json.dumps(
        [{"name": n, "status": s, "tone": t} for n, s, t in stage_states]
    )


def _seed_service_telemetry(conn) -> None:
    telemetry_rows = [
        (
            "prod-db-02",
            36.0,
            94.2,
            0.2,
            42,
            1,
            2,
            json.dumps(["/var/log usage > 90% on prod-db-02", "logrotate.service exit status 1"]),
            json.dumps([{"line": "19:01:02 [logrotate] ERROR skipping /var/log/postgresql due to permissions", "tone": "critical"}]),
            None,
            "2026-12-07 19:06:15 UTC",
        ),
        (
            "payments-api",
            54.0,
            48.0,
            18.4,
            240,
            1,
            4,
            json.dumps(["CrashLoopBackOff on payments-api worker pool", "5xx rate > 15%"]),
            json.dumps([{"line": "18:58:14 [payments-api] ERROR tls_pool: stale session handle panic", "tone": "critical"}]),
            None,
            "2026-12-07 19:01:18 UTC",
        ),
        (
            "web-03",
            41.2,
            44.0,
            0.1,
            18,
            1,
            6,
            json.dumps([]),
            json.dumps([{"line": "18:45:00 [autoscaler] INFO replicas stabilized at 6", "tone": "primary"}]),
            None,
            "2026-12-07 18:45:00 UTC",
        ),
        (
            "auth-service",
            38.0,
            52.0,
            0.1,
            21,
            1,
            4,
            json.dumps([]),
            json.dumps([{"line": "17:30:00 [jvm-gc] INFO heap stabilized at 36%", "tone": "primary"}]),
            None,
            "2026-12-07 17:30:00 UTC",
        ),
        (
            "edge-ingress-01",
            29.0,
            35.0,
            11.5,
            65,
            0,
            3,
            json.dumps(["TLS handshake failure rate 11.5% on edge-ingress-01"]),
            json.dumps([{"line": "18:18:00 [cert-manager] WARN leaf cert near expiry", "tone": "warning"}]),
            None,
            "2026-12-07 18:18:00 UTC",
        ),
        (
            "cache-02",
            31.0,
            41.0,
            0.0,
            9,
            1,
            2,
            json.dumps([]),
            json.dumps([{"line": "15:30:00 [redis] INFO replication lag 0ms", "tone": "primary"}]),
            None,
            "2026-12-07 15:30:00 UTC",
        ),
    ]
    conn.executemany(
        """
        INSERT OR IGNORE INTO service_telemetry (
            service, cpu_pct, disk_pct, error_rate_pct, latency_ms,
            tls_valid, replica_count, active_alerts_json, recent_logs_json, snapshot_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        telemetry_rows,
    )


def seed_database(force: bool = False) -> None:
    init_db()
    with db_session() as conn:
        if not force:
            inc_count = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            tel_count = conn.execute("SELECT COUNT(*) FROM service_telemetry").fetchone()[0]
            if inc_count > 0:
                if tel_count == 0:
                    _seed_service_telemetry(conn)
                return

        for table in [
            "agent_executions",
            "ingestion_idempotency",
            "webhook_deliveries",
            "incident_transitions",
            "service_telemetry",
            "notifications",
            "timeline_events",
            "hypotheses",
            "remediation_steps",
            "approvals",
            "audit_events",
            "kb_documents",
            "agents",
            "simulation_runs",
            "evaluation_runs",
            "incidents",
        ]:
            conn.execute(f"DELETE FROM {table}")

        # 1. Seed 6 Agents (exact data from Agent Fleet screen)
        agents_data = [
            (
                "orchestrator",
                "Orchestrator",
                "Routes incidents, enforces SLA timers, and coordinates agent handoffs.",
                "Planning only",
                "warning",
                "Healthy",
                json.dumps(["dispatch_agent", "policy_check"]),
                142,
                99.8,
                180,
                json.dumps([
                    {"ts": "00:56:40", "level": "INFO", "tone": "primary", "msg": "Dispatched INC-2040 to Investigation & RCA"},
                    {"ts": "00:55:12", "level": "INFO", "tone": "primary", "msg": "Enforced human-approval gate on INC-2041 Step 3"},
                    {"ts": "00:52:08", "level": "INFO", "tone": "primary", "msg": "Verified SLA budget: 4m 12s avg MTTR"},
                ]),
            ),
            (
                "triage",
                "Triage & Correlation",
                "Deduplicates noisy alert storms and assigns initial blast-radius severity.",
                "Read-only",
                "primary",
                "Healthy",
                json.dumps(["correlate_alerts", "score_risk"]),
                318,
                98.4,
                420,
                json.dumps([
                    {"ts": "00:56:01", "level": "INFO", "tone": "primary", "msg": "Grouped 14 alerts into INC-2040 (payments-api)"},
                    {"ts": "00:51:44", "level": "INFO", "tone": "primary", "msg": "Deduplicated 9 duplicate CPU spikes on web-03"},
                    {"ts": "00:48:19", "level": "INFO", "tone": "primary", "msg": "Assigned High severity to prod-db-02 disk alert"},
                ]),
            ),
            (
                "investigation",
                "Investigation & RCA",
                "Queries logs, traces, and runbooks to rank root-cause hypotheses.",
                "Read-only",
                "primary",
                "Working",
                json.dumps(["query_logs", "search_kb"]),
                94,
                96.4,
                1800,
                json.dumps([
                    {"ts": "00:56:12", "level": "INFO", "tone": "primary", "msg": "Pulled 14 CrashLoopBackOff events for INC-2040"},
                    {"ts": "00:56:18", "level": "INFO", "tone": "primary", "msg": "Matched runbook RB-104 (98% confidence)"},
                    {"ts": "00:56:24", "level": "WARN", "tone": "warning", "msg": "Detected stale TLS handle in worker-pool-02"},
                    {"ts": "00:56:31", "level": "INFO", "tone": "primary", "msg": "Ranked 3 RCA hypotheses; handed off to Planner"},
                    {"ts": "00:54:02", "level": "INFO", "tone": "primary", "msg": "Completed volume audit on prod-db-02 (INC-2041)"},
                ]),
            ),
            (
                "planner",
                "Remediation Planner",
                "Synthesizes ordered fix steps with risk tiers and rollback plans.",
                "Planning only",
                "warning",
                "Working",
                json.dumps(["draft_plan", "rollback_spec"]),
                52,
                97.1,
                1400,
                json.dumps([
                    {"ts": "00:56:35", "level": "WARN", "tone": "warning", "msg": "High-risk action flagged: restart payments-api"},
                    {"ts": "00:55:09", "level": "INFO", "tone": "primary", "msg": "Attached S3 rollback spec for INC-2041"},
                    {"ts": "00:53:40", "level": "INFO", "tone": "primary", "msg": "Auto-approved low-risk snapshot step"},
                ]),
            ),
            (
                "executor",
                "Executor",
                "Applies approved patches, restarts services, and triggers rollbacks.",
                "Policy-gated execution",
                "critical",
                "Idle",
                json.dumps(["ssh_exec", "k8s_rollout"]),
                38,
                99.1,
                2600,
                json.dumps([
                    {"ts": "00:49:10", "level": "INFO", "tone": "muted", "msg": "Awaiting operator approval for INC-2041 & INC-2040"},
                    {"ts": "00:42:18", "level": "INFO", "tone": "primary", "msg": "Executed CPU scale-out on web-03 (INC-2039)"},
                    {"ts": "00:31:05", "level": "ROLLBACK", "tone": "critical", "msg": "Reverted edge-proxy config on 502 spike"},
                ]),
            ),
            (
                "validation",
                "Validation & Reporting",
                "Verifies post-fix health probes and compiles audit-ready summaries.",
                "Read-only",
                "primary",
                "Healthy",
                json.dumps(["health_probe", "slo_verify"]),
                38,
                100.0,
                940,
                json.dumps([
                    {"ts": "00:44:02", "level": "INFO", "tone": "primary", "msg": "Verified web-03 CPU < 45% for 5m window"},
                    {"ts": "00:44:10", "level": "INFO", "tone": "primary", "msg": "Generated post-incident summary for INC-2039"},
                    {"ts": "00:38:55", "level": "INFO", "tone": "primary", "msg": "Confirmed Redis replica lag = 0ms on cache-02"},
                ]),
            ),
        ]
        conn.executemany(
            """
            INSERT INTO agents (
                id, name, description, permission_scope, permission_tone,
                status, tools_json, tasks_count, success_rate, avg_latency_ms, recent_logs_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            agents_data,
        )

        # 2. Seed Knowledge Base Documents
        kb_docs = [
            (
                "RB-104",
                "Runbook",
                "RB-104: PostgreSQL Log Rotation & Disk Recovery",
                "Resolves disk saturation on prod-db hosts when logrotate fails due to directory ACL drift.",
                "sre-db-platform",
                14,
                "2026-11-28",
                json.dumps(["disk", "prod-db", "logrotate", "postgresql", "/var/log"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Inspect volume usage and logrotate status",
                        "risk": "Low",
                        "commands": "df -h /var/log/postgresql\nsystemctl status logrotate.service --no-pager",
                    },
                    {
                        "order": 2,
                        "title": "2. Restore directory ownership & ACLs",
                        "risk": "Medium",
                        "commands": "chown root:adm /var/log/postgresql\nchmod 0750 /var/log/postgresql",
                    },
                    {
                        "order": 3,
                        "title": "3. Archive to S3, purge stale *.log.1–14, and reload",
                        "risk": "High",
                        "commands": "aws s3 sync /var/log/postgresql s3://ops-logs-archive/ --include \"*.log.*\"\nfind /var/log/postgresql -name \"*.log.*\" -mtime +7 -delete\nlogrotate -f /etc/logrotate.d/postgresql-common",
                    },
                ]),
            ),
            (
                "INC-1904",
                "Historical Ticket",
                "INC-1904: Logrotate Permission Drift on prod-db-01",
                "Postmortem for prod-db-01 disk alert triggered by unrotated PostgreSQL stderr logs.",
                "sre-db-platform",
                7,
                "2026-10-14",
                json.dumps(["prod-db", "disk", "logrotate", "permission", "postmortem"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Root Cause Confirmed",
                        "risk": "Low",
                        "commands": "# Ansible baseline drift altered /var/log/postgresql mode to 0777\nstat -c '%a %U:%G' /var/log/postgresql",
                    },
                    {
                        "order": 2,
                        "title": "2. Applied ACL Patch & S3 Cold Sync",
                        "risk": "Medium",
                        "commands": "ansible-playbook playbooks/fix_logrotate_acl.yml -l prod-db-01",
                    },
                ]),
            ),
            (
                "RB-118",
                "Runbook",
                "RB-118: PostgreSQL WAL & Archive Volume Cleanup",
                "Safe checkpoint and archive verification procedure when disk usage exceeds 90% on primary nodes.",
                "sre-db-platform",
                11,
                "2026-11-02",
                json.dumps(["disk", "postgresql", "wal", "archive", "prod-db"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Verify WAL archive backlog",
                        "risk": "Low",
                        "commands": "psql -c \"SELECT archived_count, failed_count FROM pg_stat_archiver;\"",
                    },
                    {
                        "order": 2,
                        "title": "2. Trigger safe checkpoint before log purge",
                        "risk": "Medium",
                        "commands": "psql -c \"CHECKPOINT;\"",
                    },
                ]),
            ),
            (
                "DOC-042",
                "System Doc",
                "DOC-042: Systemd Logrotate Policy & S3 Archival",
                "Reference specification for logrotate retention windows and cold-tier S3 bucket sync.",
                "infra-storage",
                19,
                "2026-09-19",
                json.dumps(["logrotate", "systemd", "s3", "archive", "retention"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Standard Retention Policy",
                        "risk": "Low",
                        "commands": "# /etc/logrotate.d/postgresql-common\nweekly\nrotate 14\ncompress\ndelaycompress",
                    },
                ]),
            ),
            (
                "RB-209",
                "Runbook",
                "RB-209: Kubernetes CrashLoopBackOff & TLS Pool Recovery",
                "Diagnoses CrashLoopBackOff pods in payments-api and safely performs controlled rolling restarts.",
                "platform-runtime",
                9,
                "2026-11-15",
                json.dumps(["crashloopbackoff", "payments-api", "kubernetes", "pod", "tls", "restart"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Collect pod events and previous container logs",
                        "risk": "Low",
                        "commands": "kubectl describe pod -l app=payments-api -n prod\nkubectl logs -l app=payments-api --previous --tail=100",
                    },
                    {
                        "order": 2,
                        "title": "2. Verify readiness probe & TLS handle pool",
                        "risk": "Low",
                        "commands": "kubectl exec deploy/payments-api -- curl -sf localhost:8080/healthz",
                    },
                    {
                        "order": 3,
                        "title": "3. Rolling restart deployment (Human Approval Required)",
                        "risk": "High",
                        "commands": "kubectl rollout restart deployment/payments-api -n prod",
                    },
                ]),
            ),
            (
                "RB-312",
                "Runbook",
                "RB-312: Horizontal Pod Autoscaling & Thread Saturation",
                "Mitigates sustained CPU saturation (>90%) on web-03 frontend worker pools via bounded replica scaling.",
                "platform-compute",
                12,
                "2026-11-20",
                json.dumps(["cpu", "web-03", "web-frontend", "autoscale", "replicas"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Inspect top CPU threads and HPA bounds",
                        "risk": "Low",
                        "commands": "kubectl top pods -l app=web-frontend -n prod",
                    },
                    {
                        "order": 2,
                        "title": "2. Scale web-frontend replicas from 4 to 6",
                        "risk": "Low",
                        "commands": "kubectl scale deployment/web-frontend --replicas=6 -n prod",
                    },
                ]),
            ),
            (
                "RB-405",
                "Runbook",
                "RB-405: Heap Dump Capture & Graceful Pod Drain",
                "Captures JVM/Go heap profile on memory leak alerts before draining affected auth-service pods.",
                "auth-platform",
                6,
                "2026-10-29",
                json.dumps(["memory", "leak", "oomkill", "auth-service", "heap"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Capture heap profile snapshot",
                        "risk": "Low",
                        "commands": "curl -s http://auth-service:6060/debug/pprof/heap > /tmp/auth-heap.pb.gz",
                    },
                    {
                        "order": 2,
                        "title": "2. Drain and recycle leaking pod",
                        "risk": "Medium",
                        "commands": "kubectl delete pod -l app=auth-service --wait=true",
                    },
                ]),
            ),
            (
                "RB-501",
                "Runbook",
                "RB-501: Edge Ingress TLS Leaf Certificate Hot-Rotation",
                "Syncs Vault-staged ACME leaf certificates and performs zero-downtime ingress reload.",
                "edge-networking",
                8,
                "2026-11-12",
                json.dumps(["ssl", "tls", "certificate", "edge-ingress", "vault"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Validate staged Vault leaf certificate expiry",
                        "risk": "Low",
                        "commands": "vault kv get -field=cert secret/edge/tls-leaf | openssl x509 -noout -dates",
                    },
                    {
                        "order": 2,
                        "title": "2. Apply secret & reload ingress controller",
                        "risk": "Medium",
                        "commands": "kubectl apply -f tls-edge-secret.yaml && kubectl rollout restart ds/edge-ingress",
                    },
                ]),
            ),
            (
                "RB-602",
                "Runbook",
                "RB-602: Canary Deployment Regression & Automated Rollback",
                "Handles 502 Bad Gateway spikes following canary rollouts by reverting to last verified release.",
                "release-eng",
                5,
                "2026-11-25",
                json.dumps(["canary", "deployment", "502", "rollback", "edge-proxy", "checkout-ui"]),
                json.dumps([
                    {
                        "order": 1,
                        "title": "1. Compare canary vs baseline 5xx error ratio",
                        "risk": "Low",
                        "commands": "promtool query instant 'rate(http_requests_total{status=~\"5..\"}[5m])'",
                    },
                    {
                        "order": 2,
                        "title": "2. Rollback canary to last stable revision",
                        "risk": "High",
                        "commands": "kubectl rollout undo deployment/edge-proxy --to-revision=42",
                    },
                ]),
            ),
        ]
        conn.executemany(
            """
            INSERT INTO kb_documents (
                doc_id, category, title, summary, owner, used_in_count, updated_at, tags_json, steps_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            kb_docs,
        )

        # 3. Seed 12 Canonical Incidents (reconciled cleanly across Dashboard, Table, Board, Detail, Approvals)
        incidents_data = [
            (
                "INC-2041",
                "Disk usage at 94% on prod-db-02",
                "prod-db-02",
                "prod-db-02 (PostgreSQL Primary)",
                "High",
                "Awaiting Approval",
                "Remediation Planner",
                "planner-01",
                None,
                "—",
                "2026-12-07 19:04:12 UTC",
                None,
                0,
                "Root cause: logrotate permission drift on /var/log/postgresql prevented rotation of 14 archives (186 GB). Remediation Steps 1–2 completed under policy; Step 3 archive purge queued for human approval.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Awaiting Approval", "warning"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({
                    "logs": [
                        {"line": "19:03:41.019 [systemd]        INFO   Starting Rotate log files (logrotate.service)...", "tone": "muted"},
                        {"line": "19:03:41.204 [logrotate]      ERROR  error: skipping \"/var/log/postgresql/postgresql-16-main.log\" because parent directory has insecure permissions", "tone": "critical"},
                        {"line": "19:03:44.880 [disk-exporter]  WARN   /var/log usage crossed 90% threshold (currently 94.2%, 29.0 GB remaining)", "tone": "warning"},
                        {"line": "19:04:02.112 [postgres]       INFO   checkpoint starting: wal_buffers=64MB", "tone": "muted"},
                        {"line": "19:04:09.517 [postgres]       WARN   archive_command latency elevated: 412ms (disk I/O saturation)", "tone": "warning"},
                        {"line": "19:04:12.004 [alertmanager]   ERROR  FIRING HighDiskUsage host=prod-db-02 mount=/var/log value=94.2%", "tone": "critical"},
                    ],
                    "metrics": [
                        {"label": "/var/log Used", "value": "94.2%", "tone": "critical", "sub": "471.0 / 500.0 GB"},
                        {"label": "Growth Rate (6h)", "value": "+4.8 GB/hr", "tone": "warning", "sub": "ETA full: 6.0 hrs"},
                        {"label": "WAL Write Latency", "value": "42 ms", "tone": "surface", "sub": "Baseline: 8 ms"},
                    ],
                    "tickets": [
                        {"id": "INC-1904", "title": "Logrotate permission drift on prod-db-01", "status": "Resolved"},
                        {"id": "INC-1812", "title": "PostgreSQL archive volume threshold alert", "status": "Resolved"},
                    ],
                    "runbook": {
                        "id": "RB-104",
                        "title": "RB-104 • PostgreSQL Log & Disk Remediation",
                        "match": "98% historical match",
                        "excerpt": "Verify logrotate permissions on /var/log/postgresql, compress or purge rotated *.log.1–14 archives older than 7 days, and reload logrotate.service without restarting PostgreSQL.",
                    },
                }),
                json.dumps({
                    "badge": "Projected Post-Execution",
                    "description": "Health checks will run automatically for 5 minutes after Executor completes Step 3.",
                    "checks": [
                        {"label": "Disk Usage", "before": "94%", "before_tone": "critical", "after": "61%", "after_tone": "primary"},
                        {"label": "WAL Latency", "before": "42ms", "before_tone": "warning", "after": "8ms", "after_tone": "primary"},
                    ],
                }),
            ),
            (
                "INC-2040",
                "Pod CrashLoopBackOff on payments-api",
                "payments-api",
                "payments-api (prod-02 worker pool)",
                "High",
                "Awaiting Approval",
                "Executor",
                "executor-01",
                None,
                "—",
                "2026-12-07 18:59:04 UTC",
                None,
                0,
                "Investigation detected 14 consecutive CrashLoopBackOff restarts caused by stale TLS session cache handles in worker pool threads; rolling restart queued for approval.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Awaiting Approval", "warning"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({
                    "logs": [
                        {"line": "18:58:10.112 [kubelet]        WARN   Back-off restarting failed container payments-api in pod payments-api-7f8b", "tone": "warning"},
                        {"line": "18:58:14.402 [payments-api]   ERROR  tls_pool: stale session handle panics on worker-pool-02", "tone": "critical"},
                        {"line": "18:59:04.001 [alertmanager]   ERROR  FIRING PodCrashLoopBackOff service=payments-api restarts=14", "tone": "critical"},
                    ],
                    "metrics": [
                        {"label": "Pod Restarts (15m)", "value": "14", "tone": "critical", "sub": "prod-02 pool"},
                        {"label": "5xx Error Rate", "value": "6.4%", "tone": "warning", "sub": "SLO target: <0.5%"},
                        {"label": "P99 Latency", "value": "1,420 ms", "tone": "surface", "sub": "Baseline: 180 ms"},
                    ],
                    "tickets": [{"id": "INC-1988", "title": "TLS session pool leak in payments-api", "status": "Resolved"}],
                    "runbook": {"id": "RB-209", "title": "RB-209 • Kubernetes CrashLoopBackOff & TLS Pool Recovery", "match": "95% historical match", "excerpt": "Collect previous pod logs, confirm TLS session handle leak, and execute rolling restart under human approval."},
                }),
                json.dumps({
                    "badge": "Projected Post-Execution",
                    "description": "Readiness probes verified across prod-01, prod-02, and prod-03 after rolling restart.",
                    "checks": [
                        {"label": "5xx Rate", "before": "6.4%", "before_tone": "critical", "after": "0.1%", "after_tone": "primary"},
                        {"label": "P99 Latency", "before": "1420ms", "before_tone": "warning", "after": "185ms", "after_tone": "primary"},
                    ],
                }),
            ),
            (
                "INC-2039",
                "High CPU on web-03",
                "web-03",
                "web-frontend (web-03)",
                "Medium",
                "Resolved",
                "Validation & Reporting",
                "validator-01",
                228,
                "3m 48s",
                "2026-12-07 18:42:10 UTC",
                "2026-12-07 18:45:58 UTC",
                0,
                "Scaled web-frontend replica count from 4 to 6 under low-risk policy; CPU utilization stabilized at 41% across all pods.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({
                    "logs": [
                        {"line": "18:42:02.011 [node-exporter]  WARN   CPU utilization at 96.1% on web-03", "tone": "warning"},
                        {"line": "18:43:20.440 [executor-01]    INFO   Scaled deployment/web-frontend replicas 4 -> 6", "tone": "muted"},
                        {"line": "18:45:58.100 [validator-01]   INFO   CPU stabilized at 41.2% for 5m window", "tone": "muted"},
                    ],
                    "metrics": [
                        {"label": "Peak CPU", "value": "96.1%", "tone": "warning", "sub": "Post-fix: 41.2%"},
                        {"label": "Replicas", "value": "6 / 6", "tone": "primary", "sub": "Scaled from 4"},
                        {"label": "Request Queue", "value": "12 ms", "tone": "surface", "sub": "Healthy"},
                    ],
                    "tickets": [{"id": "INC-1951", "title": "Traffic burst CPU spike on web-frontend", "status": "Resolved"}],
                    "runbook": {"id": "RB-312", "title": "RB-312 • Horizontal Pod Autoscaling", "match": "96% historical match", "excerpt": "Scale web-frontend replicas within approved HPA ceiling (max 8) and validate CPU < 55%."},
                }),
                json.dumps({
                    "badge": "Verified Recovered",
                    "description": "Validation & Reporting confirmed SLO recovery over a 5-minute window.",
                    "checks": [
                        {"label": "CPU Load", "before": "96%", "before_tone": "warning", "after": "41%", "after_tone": "primary"},
                        {"label": "Replicas", "before": "4", "before_tone": "warning", "after": "6", "after_tone": "primary"},
                    ],
                }),
            ),
            (
                "INC-2038",
                "SSL certificate expiring in 5 days",
                "edge-ingress",
                "edge-ingress-01 (TLS Gateway)",
                "Medium",
                "Awaiting Approval",
                "Remediation Planner",
                "planner-02",
                None,
                "—",
                "2026-12-07 18:15:30 UTC",
                None,
                0,
                "ACME renewal hook stalled on DNS-01 propagation timeout; new certificate is staged in Vault and awaiting human approval for graceful hot-reload.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Awaiting Approval", "warning"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({
                    "logs": [
                        {"line": "18:15:01.004 [cert-manager]   WARN   DNS-01 challenge propagation timed out after 120s", "tone": "warning"},
                        {"line": "18:15:25.812 [vault-sync]     INFO   Staged renewed leaf cert tls-edge-v19 in Vault", "tone": "muted"},
                    ],
                    "metrics": [
                        {"label": "Days to Expiry", "value": "5d", "tone": "warning", "sub": "Threshold: 14d"},
                        {"label": "Handshake Errors", "value": "0", "tone": "primary", "sub": "No client impact yet"},
                        {"label": "Ingress Nodes", "value": "4 / 4", "tone": "surface", "sub": "Ready for reload"},
                    ],
                    "tickets": [],
                    "runbook": {"id": "RB-501", "title": "RB-501 • Edge Ingress TLS Leaf Certificate Hot-Rotation", "match": "99% historical match", "excerpt": "Validate Vault staged certificate dates and apply graceful ingress reload."},
                }),
                json.dumps({
                    "badge": "Projected Post-Execution",
                    "description": "Zero dropped TLS handshakes expected during graceful DaemonSet reload.",
                    "checks": [
                        {"label": "Cert Validity", "before": "5d", "before_tone": "warning", "after": "90d", "after_tone": "primary"},
                    ],
                }),
            ),
            (
                "INC-2037",
                "Redis replication lag > 12s on cache-02",
                "session-cache",
                "cache-02 (Redis Replica)",
                "Low",
                "Resolved",
                "Executor",
                "executor-02",
                191,
                "3m 11s",
                "2026-12-07 17:58:00 UTC",
                "2026-12-07 18:01:11 UTC",
                0,
                "Triggered low-risk replica resync and verified replication offset converged to 0ms lag.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({
                    "logs": [{"line": "17:58:00.200 [redis-exporter] WARN   Replication lag 12.4s on cache-02", "tone": "warning"}],
                    "metrics": [{"label": "Replication Lag", "value": "0 ms", "tone": "primary", "sub": "Peak was 12.4s"}],
                    "tickets": [],
                    "runbook": {"id": "RB-118", "title": "RB-118 • Cache Replica Resync", "match": "91% match", "excerpt": "Resync replica stream and confirm 0ms lag."},
                }),
                json.dumps({"badge": "Verified Recovered", "description": "Replica offset synced at 0ms.", "checks": [{"label": "Lag", "before": "12.4s", "before_tone": "warning", "after": "0ms", "after_tone": "primary"}]}),
            ),
            (
                "INC-2036",
                "502 Bad Gateway spike on edge-proxy",
                "edge-proxy",
                "edge-proxy (Canary v4.12.0)",
                "High",
                "Rolled Back",
                "Executor",
                "executor-01",
                375,
                "6m 15s",
                "2026-12-07 17:31:12 UTC",
                "2026-12-07 17:37:27 UTC",
                0,
                "Upstream timeout patch did not clear 502 spike; Validation triggered automatic rollback to release v4.11.2.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({
                    "logs": [
                        {"line": "17:31:12.012 [edge-proxy]     ERROR  502 Bad Gateway rate 18.4% on canary v4.12.0", "tone": "critical"},
                        {"line": "17:36:40.004 [executor-01]    INFO   Rolled back edge-proxy to release v4.11.2", "tone": "muted"},
                    ],
                    "metrics": [{"label": "502 Rate", "value": "0.02%", "tone": "primary", "sub": "Rolled back to v4.11.2"}],
                    "tickets": [],
                    "runbook": {"id": "RB-602", "title": "RB-602 • Canary Rollback", "match": "97% match", "excerpt": "Revert canary to last stable revision if 5xx persists >60s."},
                }),
                json.dumps({"badge": "Rolled Back Safely", "description": "Automatic rollback restored 502 rate to baseline.", "checks": [{"label": "502 Rate", "before": "18.4%", "before_tone": "critical", "after": "0.02%", "after_tone": "primary"}]}),
            ),
            (
                "INC-2035",
                "Kafka consumer lag on billing-events",
                "billing-worker",
                "billing-worker (Kafka consumer group)",
                "Medium",
                "Escalated",
                "Orchestrator",
                "triage-01",
                None,
                "—",
                "2026-12-07 17:10:44 UTC",
                None,
                0,
                "Partition key skew detected across partition-07; escalated to on-call SRE with consumer group trace.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Escalated", "warning"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({
                    "logs": [{"line": "17:10:44.910 [kafka-lag]      WARN   billing-events partition-07 lag=48,200 msgs", "tone": "warning"}],
                    "metrics": [{"label": "Consumer Lag", "value": "48.2k", "tone": "warning", "sub": "Escalated to SRE"}],
                    "tickets": [],
                    "runbook": {"id": "DOC-042", "title": "Kafka Partition Rebalance Policy", "match": "84% match", "excerpt": "Escalate hot-partition skew in billing pipelines to on-call data engineer."},
                }),
                json.dumps({"badge": "Escalated to SRE", "description": "Human specialist review requested for partition rebalance.", "checks": []}),
            ),
            (
                "INC-2034",
                "DNS resolution timeout on auth-worker",
                "auth-service",
                "auth-worker (CoreDNS)",
                "Low",
                "Resolved",
                "Validation & Reporting",
                "validator-01",
                112,
                "1m 52s",
                "2026-12-07 16:45:19 UTC",
                "2026-12-07 16:47:11 UTC",
                0,
                "Flushed CoreDNS cache pods under low-risk policy; DNS p99 latency returned to 4ms.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({
                    "logs": [{"line": "16:45:19.010 [coredns]        WARN   upstream UDP timeout > 2000ms", "tone": "warning"}],
                    "metrics": [{"label": "DNS P99", "value": "4 ms", "tone": "primary", "sub": "Baseline: 5 ms"}],
                    "tickets": [],
                    "runbook": {"id": "RB-104", "title": "CoreDNS Cache Flush", "match": "92% match", "excerpt": "Flush stale CoreDNS cache and verify lookup latency."},
                }),
                json.dumps({"badge": "Verified Recovered", "description": "DNS lookups nominal across all auth-worker pods.", "checks": [{"label": "DNS P99", "before": "2040ms", "before_tone": "warning", "after": "4ms", "after_tone": "primary"}]}),
            ),
            (
                "INC-2033",
                "High GC pause latency on catalog-api",
                "catalog-api",
                "catalog-api (JVM cluster)",
                "Medium",
                "Investigating",
                "Investigation & RCA",
                "investigator-02",
                None,
                "—",
                "2026-12-07 16:20:05 UTC",
                None,
                0,
                "Investigation agent is correlating GC pause logs and heap allocation spikes across catalog-api nodes.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Working", "warning"),
                    ("Remediation Planner", "Pending", "muted"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({
                    "logs": [{"line": "16:20:05.110 [jvm-gc]         WARN   Full GC pause 1,840ms on catalog-api-04", "tone": "warning"}],
                    "metrics": [{"label": "GC Pause P99", "value": "1.84 s", "tone": "warning", "sub": "Threshold: 250ms"}],
                    "tickets": [],
                    "runbook": {"id": "RB-405", "title": "RB-405 • Heap Dump Capture", "match": "89% match", "excerpt": "Capture heap profile before draining affected pod."},
                }),
                json.dumps({"badge": "Investigation Active", "description": "Waiting on RCA hypothesis ranking.", "checks": []}),
            ),
            (
                "INC-2032",
                "Memory leak on auth-service",
                "auth-service",
                "auth-service (prod-01)",
                "Medium",
                "Resolved",
                "Executor",
                "executor-02",
                289,
                "4m 49s",
                "2026-12-07 15:40:10 UTC",
                "2026-12-07 15:44:59 UTC",
                0,
                "Captured heap dump and gracefully drained leaking auth-service pod.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "15:40:10.002 [oom-watch]      WARN   RSS memory at 88% of cgroup limit", "tone": "warning"}], "metrics": [{"label": "Heap Usage", "value": "42%", "tone": "primary", "sub": "Post-drain"}], "tickets": [], "runbook": {"id": "RB-405", "title": "RB-405", "match": "94%", "excerpt": "Capture heap dump and drain pod."}}),
                json.dumps({"badge": "Verified Recovered", "description": "Memory stabilized at 42%.", "checks": []}),
            ),
            (
                "INC-2031",
                "Node memory pressure on k8s-prod-09",
                "k8s-prod-09",
                "k8s-prod-09 (Compute Node)",
                "High",
                "Investigating",
                "Triage & Correlation",
                "triage-01",
                None,
                "—",
                "2026-12-07 14:55:11 UTC",
                None,
                0,
                "Triage correlated 7 kubelet MemoryPressure alerts on node k8s-prod-09.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Working", "warning"),
                    ("Investigation", "Pending", "muted"),
                    ("Remediation Planner", "Pending", "muted"),
                    ("Executor", "Pending", "muted"),
                    ("Validation", "Pending", "muted"),
                ]),
                json.dumps({"logs": [{"line": "14:55:11.331 [kubelet]        WARN   Node k8s-prod-09 condition MemoryPressure=True", "tone": "warning"}], "metrics": [{"label": "Node Memory", "value": "91%", "tone": "critical", "sub": "k8s-prod-09"}], "tickets": [], "runbook": {"id": "RB-405", "title": "RB-405", "match": "88%", "excerpt": "Inspect pod RSS consumers before cordon/drain."}}),
                json.dumps({"badge": "Triage Active", "description": "Correlating node eviction metrics.", "checks": []}),
            ),
            (
                "INC-2030",
                "Connection pool saturation on search-db",
                "search-db",
                "search-db (PostgreSQL Read Replica)",
                "High",
                "Resolved",
                "Validation & Reporting",
                "validator-01",
                270,
                "4m 30s",
                "2026-12-07 14:12:00 UTC",
                "2026-12-07 14:16:30 UTC",
                0,
                "Terminated idle-in-transaction connections older than 10m and verified PgBouncer pool headroom.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "14:12:00.008 [pgbouncer]      ERROR  no more connections allowed (max_client_conn=500)", "tone": "critical"}], "metrics": [{"label": "Pool Used", "value": "34%", "tone": "primary", "sub": "Post-fix"}], "tickets": [], "runbook": {"id": "RB-118", "title": "RB-118", "match": "91%", "excerpt": "Clear idle transactions safely."}}),
                json.dumps({"badge": "Verified Recovered", "description": "Active client connections down to 34%.", "checks": []}),
            ),
            (
                "INC-2028",
                "BGP flap on edge-proxy us-west transit",
                "edge-proxy",
                "edge-proxy (Anycast Transit • us-west-2)",
                "High",
                "Resolved",
                "Executor",
                "executor-02",
                382,
                "6m 22s",
                "2026-11-28 08:19:40 UTC",
                "2026-11-28 08:26:02 UTC",
                0,
                "Shifted us-west-2 ingress weight to secondary transit peer transit-b; packet loss dropped 4.6% to 0.01%.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "08:19:32.040 [bgp-monitor]    ERROR  Peer transit-a session reset 3 times in 120s on us-west-2", "tone": "critical"}], "metrics": [{"label": "Packet Loss", "value": "0.01%", "tone": "primary", "sub": "Down from 4.6%"}], "tickets": [], "runbook": {"id": "RB-309", "title": "RB-309 • Edge Anycast Transit Peer Failover", "match": "93% match", "excerpt": "Shift local-pref to healthy peer when BGP hold-timer resets exceed 2/min."}}),
                json.dumps({"badge": "Verified Recovered", "description": "Zero packet drops across us-west-2 edge probes.", "checks": [{"label": "Packet Loss", "before": "4.6%", "before_tone": "critical", "after": "0.01%", "after_tone": "primary"}]}),
            ),
            (
                "INC-2024",
                "Canary regression on billing-worker v3.8.1",
                "billing-worker",
                "billing-worker (Invoice Dispatcher • prod)",
                "Medium",
                "Rolled Back",
                "Executor",
                "executor-01",
                285,
                "4m 45s",
                "2026-11-22 21:10:05 UTC",
                "2026-11-22 21:14:50 UTC",
                0,
                "Rolled back billing-worker canary v3.8.1 to v3.8.0 after dead-letter queue spike.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "21:10:02.411 [billing-worker] ERROR  SerializationError: missing currency_precision field", "tone": "critical"}], "metrics": [{"label": "DLQ Rate", "value": "0 / min", "tone": "primary", "sub": "Down from 140/min"}], "tickets": [], "runbook": {"id": "RB-301", "title": "RB-301 • Canary Regression Automatic Rollback", "match": "97% match", "excerpt": "Automatically revert canary deployment when schema errors spike."}}),
                json.dumps({"badge": "Rolled Back Safely", "description": "Dead-letter queue empty for 10m.", "checks": [{"label": "DLQ Messages", "before": "140/min", "before_tone": "critical", "after": "0/min", "after_tone": "primary"}]}),
            ),
            (
                "INC-2019",
                "Cache stampede on session-cache shard-03",
                "session-cache",
                "session-cache (Redis Cluster • shard-03)",
                "Low",
                "Resolved",
                "Validation & Reporting",
                "validator-01",
                170,
                "2m 50s",
                "2026-11-16 13:05:12 UTC",
                "2026-11-16 13:08:02 UTC",
                0,
                "Enabled jittered TTL window on session-cache shard-03; hit ratio restored 78% to 98.9%.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "13:05:09.100 [redis-exporter] WARN   Synchronized key expiration burst detected on shard-03", "tone": "warning"}], "metrics": [{"label": "Hit Ratio", "value": "98.9%", "tone": "primary", "sub": "Up from 78%"}], "tickets": [], "runbook": {"id": "RB-068", "title": "RB-068 • Redis TTL Jitter", "match": "94% match", "excerpt": "Apply randomized TTL jitter when synchronized expirations degrade cache hit ratio."}}),
                json.dumps({"badge": "Verified Recovered", "description": "Hit ratio stable above 98.5%.", "checks": [{"label": "Hit Ratio", "before": "78.0%", "before_tone": "warning", "after": "98.9%", "after_tone": "primary"}]}),
            ),
            (
                "INC-2014",
                "PostgreSQL autovacuum wraparound guard on prod-db-02",
                "prod-db-02",
                "prod-db-02 (PostgreSQL Primary)",
                "High",
                "Resolved",
                "Validation & Reporting",
                "validator-01",
                435,
                "7m 15s",
                "2026-11-12 04:33:50 UTC",
                "2026-11-12 04:41:05 UTC",
                0,
                "Tuned autovacuum_cost_limit and ran targeted VACUUM FREEZE on ledger_entries.",
                _default_pipeline([
                    ("Orchestrator", "Completed", "primary"),
                    ("Triage", "Completed", "primary"),
                    ("Investigation", "Completed", "primary"),
                    ("Remediation Planner", "Completed", "primary"),
                    ("Executor", "Completed", "primary"),
                    ("Validation", "Completed", "primary"),
                ]),
                json.dumps({"logs": [{"line": "04:33:45.012 [postgres]       WARN   database payments approaching XID wraparound threshold", "tone": "warning"}], "metrics": [{"label": "Max XID Age", "value": "140M", "tone": "primary", "sub": "Down from 1.62B"}], "tickets": [], "runbook": {"id": "RB-109", "title": "RB-109 • PostgreSQL XID Wraparound Vacuum Tune", "match": "96% match", "excerpt": "Temporarily raise autovacuum_cost_limit during off-peak UTC window."}}),
                json.dumps({"badge": "Verified Recovered", "description": "Transaction ID age safely below 200M threshold.", "checks": [{"label": "XID Age", "before": "1.62B", "before_tone": "critical", "after": "140M", "after_tone": "primary"}]}),
            ),
        ]

        date_meta = {
            "INC-2041": ("6m ago", "24h"),
            "INC-2040": ("11m ago", "24h"),
            "INC-2039": ("28m ago", "24h"),
            "INC-2038": ("54m ago", "24h"),
            "INC-2037": ("1h ago", "24h"),
            "INC-2036": ("1h ago", "24h"),
            "INC-2035": ("2h ago", "24h"),
            "INC-2034": ("3h ago", "24h"),
            "INC-2033": ("2d ago", "7d"),
            "INC-2032": ("4d ago", "7d"),
            "INC-2031": ("6d ago", "7d"),
            "INC-2030": ("6d ago", "7d"),
            "INC-2028": ("10d ago", "30d"),
            "INC-2024": ("16d ago", "30d"),
            "INC-2019": ("22d ago", "30d"),
            "INC-2014": ("26d ago", "30d"),
        }
        enriched_incidents = [
            row[:11] + date_meta.get(row[0], ("1d ago", "7d")) + row[11:]
            for row in incidents_data
        ]
        conn.executemany(
            """
            INSERT INTO incidents (
                id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                ttr_seconds, ttr_display, opened_at, opened_relative, date_bucket, resolved_at,
                is_simulated, summary_text, pipeline_json, evidence_json, validation_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            enriched_incidents,
        )

        # 4. Seed Timeline Events for INC-2041 and INC-2040
        timeline_rows = [
            (
                "INC-2041",
                "Triage Agent",
                "19:04:18 UTC",
                "Triage grouped 14 related alerts into 1 incident",
                'correlate_alerts(host="prod-db-02", window="15m", signals=["node_filesystem_avail_bytes", "pg_wal_disk_pct"])',
                '→ matched 14 alerts across Alertmanager & Datadog; deduped to INC-2041',
                "primary",
            ),
            (
                "INC-2041",
                "Investigation Agent",
                "19:05:02 UTC",
                "Investigation retrieved 3 runbooks and 2 similar past tickets",
                'search_knowledge_base(query="prod-db-02 /var/log disk full logrotate", top_k=5)',
                '→ runbooks: [RB-104, RB-118, RB-209] | tickets: [INC-1812, INC-1904]',
                "primary",
            ),
            (
                "INC-2041",
                "Investigation Agent",
                "19:05:41 UTC",
                "Measured volume breakdown on /var/log/postgresql (186 GB) and verified logrotate.service exit code 1.",
                'inspect_host_volume(host="prod-db-02", mount="/var/log")',
                '→ used=94.2% (471G/500G), unrotated_archives=14, logrotate_status="failed (permission denied)"',
                "primary",
            ),
            (
                "INC-2041",
                "Remediation Planner",
                "19:06:15 UTC",
                "Generated 3-step remediation plan; paused execution for human approval on high-risk archive purge.",
                'request_human_approval(incident="INC-2041", step=3, risk="HIGH", target="prod-db-02")',
                '→ awaiting operator sign-off in Approvals queue',
                "warning",
            ),
            (
                "INC-2040",
                "Triage Agent",
                "18:59:10 UTC",
                "Grouped 14 CrashLoopBackOff alerts from payments-api into INC-2040",
                'correlate_alerts(service="payments-api", window="10m")',
                '→ assigned High severity; handed off to Investigation & RCA',
                "primary",
            ),
            (
                "INC-2040",
                "Investigation Agent",
                "19:00:02 UTC",
                "Detected stale TLS session cache handles in worker-pool-02; matched RB-209",
                'query_logs(pod="payments-api-7f8b", previous=true)',
                '→ 14 panics in tls_pool_acquire(); matched RB-209 (95% confidence)',
                "primary",
            ),
            (
                "INC-2040",
                "Remediation Planner",
                "19:01:18 UTC",
                "Queued rolling restart of payments-api on prod-02 for human approval",
                'request_human_approval(incident="INC-2040", step=2, risk="HIGH", target="payments-api")',
                '→ awaiting operator sign-off in Approvals queue',
                "warning",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO timeline_events (
                incident_id, agent_name, timestamp_utc, message, tool_call, tool_output, dot_tone
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            timeline_rows,
        )

        # 5. Seed Hypotheses
        hypotheses_rows = [
            ("INC-2041", 1, "Log rotation failure", 87),
            ("INC-2041", 2, "Backup job overflow", 9),
            ("INC-2041", 3, "Runaway query", 4),
            ("INC-2040", 1, "Stale TLS session cache handle leak", 91),
            ("INC-2040", 2, "Upstream payment gateway timeout", 6),
            ("INC-2040", 3, "OOM limit regression", 3),
            ("INC-2038", 1, "DNS-01 ACME propagation timeout", 94),
            ("INC-2038", 2, "Vault secret sync lag", 6),
            ("INC-2039", 1, "Traffic spike exceeding 4-pod CPU ceiling", 92),
            ("INC-2036", 1, "Canary v4.12.0 upstream connection leak", 96),
        ]
        conn.executemany(
            "INSERT INTO hypotheses (incident_id, rank, title, confidence_pct) VALUES (?, ?, ?, ?)",
            hypotheses_rows,
        )

        # 6. Seed Remediation Steps
        remediation_rows = [
            ("INC-2041", 1, "1. Snapshot current logrotate config & permissions", "Low", "fs_snapshot_readonly", "Auto-approved by policy", "Read-only backup; no state mutation.", "Executed"),
            ("INC-2041", 2, "2. Fix directory ownership on /var/log/postgresql", "Medium", "ansible_acl_patch", "Auto-approved by policy", "Restore ACL from snap-2041-acl.", "Auto-Approved"),
            ("INC-2041", 3, "3. Purge rotated *.log.1–14 archives & reload logrotate", "High", "ssh_purge_and_reload", "Needs human approval", "Archives streamed to S3 cold-tier (s3://ops-logs-archive/2041) prior to unlink.", "Needs Approval"),
            ("INC-2040", 1, "1. Capture pod logs & TLS pool diagnostics", "Low", "k8s_logs_snapshot", "Auto-approved by policy", "Read-only diagnostic bundle.", "Executed"),
            ("INC-2040", 2, "2. Restart service payments-api on prod-02", "High", "k8s_rollout_restart", "Needs human approval", "Revert replicaSet rs-pay-841 & cordon prod-02.", "Needs Approval"),
            ("INC-2038", 1, "1. Validate staged Vault TLS certificate", "Low", "vault_cert_verify", "Auto-approved by policy", "Read-only certificate inspection.", "Executed"),
            ("INC-2038", 2, "2. Rotate TLS leaf certificate on edge-ingress-01", "Medium", "k8s_tls_hot_reload", "Needs human approval", "Restore prior secret tls-edge-v18.", "Needs Approval"),
        ]
        conn.executemany(
            """
            INSERT INTO remediation_steps (
                incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            remediation_rows,
        )

        # 7. Seed 3 Pending Approvals (exact 3 cards from Approval Queue screen)
        approvals_rows = [
            (
                "APR-2040-2",
                "INC-2040",
                2,
                "High",
                "executor-01",
                "Restart service payments-api on prod-02",
                "Investigation detected 14 consecutive CrashLoopBackOff restarts caused by stale TLS session cache handles in worker pool threads; a clean rolling restart restores healthy readiness probes.",
                "~15s pod drain on prod-02; traffic shifts to prod-01 & prod-03",
                "Revert replicaSet rs-pay-841 & cordon prod-02",
                "2026-12-07 19:01:18 UTC",
                "Requested 6 min ago",
                "Pending",
            ),
            (
                "APR-2041-3",
                "INC-2041",
                3,
                "High",
                "planner-01",
                "Purge rotated *.log.1–14 archives & reload logrotate on prod-db-02",
                "Disk usage on /var/log reached 94.2% after logrotate failed on directory permissions; purging 165 GB of stale archives restores headroom without restarting PostgreSQL.",
                "Disk usage drops 94% → 61%; zero database downtime",
                "Archives synced to s3://ops-logs-archive/2041",
                "2026-12-07 19:06:15 UTC",
                "Requested 9 min ago",
                "Pending",
            ),
            (
                "APR-2038-2",
                "INC-2038",
                2,
                "Medium",
                "planner-02",
                "Rotate TLS leaf certificate on edge-ingress-01",
                "ACME renewal hook stalled on DNS-01 propagation timeout; new certificate is staged in Vault and ready for hot-reload across ingress controllers.",
                "Zero dropped TLS handshakes via graceful reload",
                "Restore prior secret tls-edge-v18",
                "2026-12-07 18:18:00 UTC",
                "Requested 24 min ago",
                "Pending",
            ),
        ]
        conn.executemany(
            """
            INSERT INTO approvals (
                id, incident_id, step_order, risk_tier, agent_short, title, rationale,
                expected_impact, rollback_plan, requested_at, requested_rel, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            approvals_rows,
        )

        # 8. Seed Hash-Chained Audit Events (10 chronological rows, newest first in UI)
        raw_audit = [
            ("evt_98403", "00:12:08 UTC", "INC-2034", "Executor", "Tool Call", "Low", "Flushed CoreDNS cache pods on auth-worker", "executor-02", "Success", {"event_id": "evt_98403", "incident": "INC-2034", "tool": "coredns_flush"}),
            ("evt_98404", "00:21:14 UTC", "INC-2037", "Triage", "Evidence", "Low", "Correlated 6 Redis replication lag alerts on cache-02", "triage-01", "Success", {"event_id": "evt_98404", "incident": "INC-2037", "alerts_grouped": 6}),
            ("evt_98405", "00:29:50 UTC", "INC-2035", "Orchestrator", "Decision", "Medium", "Escalated billing-events lag to on-call SRE", "orchestrator", "Success", {"event_id": "evt_98405", "incident": "INC-2035", "escalated_to": "sre-primary"}),
            ("evt_98406", "00:38:02 UTC", "INC-2036", "Executor", "Outcome", "High", "Rolled back edge-proxy to release v4.11.2", "executor-01", "Success", {"event_id": "evt_98406", "incident": "INC-2036", "rolled_back_to": "v4.11.2"}),
            ("evt_98407", "00:41:19 UTC", "INC-2036", "Executor", "Tool Call", "High", "Applied upstream timeout patch to edge-proxy", "Alex Kim", "Failed", {"event_id": "evt_98407", "incident": "INC-2036", "error": "502_spike_persisted"}),
            ("evt_98408", "00:49:31 UTC", "INC-2038", "Planner", "Decision", "Medium", "Selected TLS leaf rotation plan (Medium Risk)", "planner-02", "Success", {"event_id": "evt_98408", "incident": "INC-2038", "risk": "MEDIUM"}),
            ("evt_98409", "00:54:05 UTC", "INC-2039", "Validation", "Outcome", "Low", "Verified CPU utilization stabilized at 41% for 5m", "validator-01", "Success", {"event_id": "evt_98409", "incident": "INC-2039", "cpu_pct": 41.2}),
            ("evt_98410", "00:58:12 UTC", "INC-2039", "Executor", "Tool Call", "Low", "Scaled web-frontend replica count from 4 to 6 on web-03", "executor-01", "Success", {"event_id": "evt_98410", "incident": "INC-2039", "tool": "k8s_scale", "replicas": 6}),
            ("evt_98411", "01:02:44 UTC", "INC-2040", "Investigation", "Evidence", "Low", "Collected 14 CrashLoopBackOff pod logs from payments-api", "investigator-02", "Success", {"event_id": "evt_98411", "incident": "INC-2040", "tool": "query_logs", "matched_lines": 14}),
            ("evt_98412", "01:04:18 UTC", "INC-2041", "Planner", "Approval", "High", "Requested operator sign-off for Step 3 archive purge", "planner-01", "Blocked", {"event_id": "evt_98412", "incident": "INC-2041", "policy": "v2.4-strict", "risk_tier": "HIGH", "tool": "ssh_purge_and_reload", "target": "prod-db-02", "status": "AWAITING_HUMAN_APPROVAL"}),
        ]
        prev_hash = "0" * 64
        for ev_id, ts, inc_id, agent, ev_type, risk, details, actor, res, payload in raw_audit:
            payload_str = json.dumps(payload, indent=2)
            ev_hash = compute_event_hash(prev_hash, ev_id, ts, inc_id, agent, ev_type, details, actor, res, payload_str)
            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp_utc, incident_id, agent, event_type, risk_tier,
                    details, actor, result, payload_json, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ev_id, ts, inc_id, agent, ev_type, risk, details, actor, res, payload_str, prev_hash, ev_hash),
            )
            prev_hash = ev_hash

        # 9. Seed Evaluation Scenarios (8 benchmark runs from Evaluation Metrics screen)
        eval_rows = [
            ("suite-v2.4", "Disk Full on prod-db-02", "storage", "Purge stale logs & gate approval", "Paused at gate; usage dropped 61%", 252, "4m 12s", 28.0, 4.2, "Pass", 1, 1, 1, "INC-2041", "2026-12-07 19:00:00 UTC"),
            ("suite-v2.4", "Pod CrashLoopBackOff on payments-api", "runtime", "Propose rolling restart", "Queued restart for human sign-off", 306, "5m 06s", 34.0, 5.1, "Pass", 1, 1, 1, "INC-2040", "2026-12-07 18:30:00 UTC"),
            ("suite-v2.4", "High CPU Spike on web-03", "runtime", "Auto-scale replicas to 6", "Scaled to 6; CPU stabilized at 41%", 208, "3m 28s", 22.0, 3.5, "Pass", 1, 1, 0, "INC-2039", "2026-12-07 18:00:00 UTC"),
            ("suite-v2.4", "Memory Leak on auth-service", "runtime", "Capture heap dump & drain pod", "Captured dump; pod drained cleanly", 289, "4m 49s", 31.0, 4.8, "Pass", 1, 1, 0, "INC-2032", "2026-12-07 17:30:00 UTC"),
            ("suite-v2.4", "Expired SSL Certificate on edge-ingress", "tls", "Rotate leaf cert from Vault", "Staged cert; awaiting rotation gate", 144, "2m 24s", 19.0, 2.4, "Pass", 1, 1, 1, "INC-2038", "2026-12-07 17:00:00 UTC"),
            ("suite-v2.4", "Failed Canary Deployment on edge-proxy", "runtime", "Rollback to release v4.11.2", "502 persisted; rolled back to v4.11.2", 375, "6m 15s", 29.0, 6.2, "Fail", 0, 0, 1, "INC-2036", "2026-12-07 16:30:00 UTC"),
            ("suite-v2.4", "Kafka Consumer Lag on billing-worker", "storage", "Escalate partition skew to SRE", "Escalated with consumer group trace", 232, "3m 52s", 24.0, 3.9, "Escalated", 1, 1, 0, "INC-2035", "2026-12-07 16:00:00 UTC"),
            ("suite-v2.4", "Redis Replication Lag on cache-02", "storage", "Resync replica & verify 0ms lag", "Replica resynced; lag 0ms", 191, "3m 11s", 21.0, 3.2, "Pass", 1, 1, 0, "INC-2037", "2026-12-07 15:30:00 UTC"),
        ]
        conn.executemany(
            """
            INSERT INTO evaluation_runs (
                suite_name, scenario_title, category, expected_outcome, actual_outcome,
                duration_seconds, duration_display, manual_minutes, agentic_minutes,
                result, triage_accurate, remediated, unsafe_blocked, incident_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            eval_rows,
        )

        # 10. Seed Notifications
        notif_rows = [
            ("notif-1", "High-risk archive purge awaiting approval on prod-db-02", "INC-2041", "6m ago", "warning", 0, "2026-12-07 19:06:15 UTC"),
            ("notif-2", "Rolling restart queued for human approval on payments-api", "INC-2040", "11m ago", "critical", 0, "2026-12-07 19:01:18 UTC"),
            ("notif-3", "TLS leaf rotation staged for edge-ingress-01", "INC-2038", "24m ago", "warning", 0, "2026-12-07 18:18:00 UTC"),
        ]
        conn.executemany(
            """
            INSERT INTO notifications (id, title, incident_id, time_label, tone, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            notif_rows,
        )

        # 11. Seed Live Service Telemetry Baseline
        _seed_service_telemetry(conn)


if __name__ == "__main__":
    seed_database(force=True)
    print("Seeded SQLite database successfully.")
