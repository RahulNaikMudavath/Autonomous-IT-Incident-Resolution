from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_aegisops.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")

    from backend.app.config import settings
    settings.database_path = str(db_file)
    settings.gemini_api_key = ""

    from backend.app.db.seed import seed_database
    seed_database(force=True)

    from backend.app.api.routes import orchestrator
    orchestrator.gemini.configure("")

    from backend.app.main import app
    with TestClient(app) as c:
        yield c


def test_spa_index_and_bootstrap_state(client: TestClient):
    res = client.get("/")
    assert res.status_code == 200
    assert '<div id="root"></div>' in res.text

    boot = client.get("/api/bootstrap")
    assert boot.status_code == 200
    data = boot.json()
    assert len(data["incidents"]) == 16
    assert any(i["dateBucket"] == "30d" for i in data["incidents"])
    assert any(i["dateBucket"] == "7d" for i in data["incidents"])
    assert len(data["approvals"]) == 3
    assert len(data["agents"]) == 6
    assert len(data["kbDocs"]) >= 9
    assert data["integrity"]["verified"] is True


def test_policy_engine_enforces_least_privilege_and_risk_gates():
    from backend.app.services.policy import PolicyEngine

    policy = PolicyEngine("v2.4-strict")

    unauthorized = policy.evaluate(agent_id="triage", tool_name="ssh_purge_and_reload")
    assert not unauthorized.permitted
    assert unauthorized.requires_human_approval

    high_risk = policy.evaluate(agent_id="executor", tool_name="ssh_purge_and_reload")
    assert high_risk.permitted
    assert high_risk.risk_tier == "High"
    assert high_risk.requires_human_approval

    low_risk = policy.evaluate(agent_id="investigation", tool_name="query_logs")
    assert low_risk.permitted
    assert low_risk.risk_tier == "Low"
    assert not low_risk.requires_human_approval


def test_rag_retrieves_relevant_runbook(client: TestClient):
    res = client.get("/api/kb", params={"q": "logrotate disk prod-db", "category": "All"})
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 1
    assert data["results"][0]["doc_id"] == "RB-104"

    filtered = client.get("/api/kb", params={"q": "disk", "category": "Historical Ticket"})
    assert filtered.status_code == 200
    assert all(r["category"] == "Historical Ticket" for r in filtered.json()["results"])


def test_audit_hash_chain_integrity_and_csv_export(client: TestClient):
    verify = client.get("/api/audit/verify")
    assert verify.status_code == 200
    v_data = verify.json()
    assert v_data["verified"] is True
    assert v_data["total_events"] >= 10

    csv_res = client.get("/api/audit/export.csv")
    assert csv_res.status_code == 200
    assert "event_id,timestamp_utc,incident_id" in csv_res.text


def test_simulator_and_human_approval_workflow(client: TestClient):
    sim_res = client.post(
        "/api/simulator/run",
        json={
            "scenario_key": "service-crash",
            "target_service": "payments-api",
            "severity": "Critical",
            "require_human_approval": True,
            "incident_id": "INC-2042",
        },
    )
    assert sim_res.status_code == 200
    sim = sim_res.json()
    assert sim["incident_id"] == "INC-2042"
    assert sim["status"] == "Awaiting Approval"
    assert sim["approval_id"] is not None

    dec_res = client.post(
        "/api/incidents/INC-2042/decide",
        json={"action": "approve", "note": "Approved in pytest"},
    )
    assert dec_res.status_code == 200
    assert dec_res.json()["incident_status"] == "Resolved"

    verify = client.get("/api/audit/verify").json()
    assert verify["verified"] is True


def test_escalate_rollback_and_reset_endpoints(client: TestClient):
    esc = client.post("/api/incidents/INC-2040/escalate", json={"actor": "Alex Kim"})
    assert esc.status_code == 200
    assert esc.json()["status"] == "Escalated"

    rb = client.post("/api/incidents/INC-2039/rollback", json={"actor": "Alex Kim"})
    assert rb.status_code == 200
    assert rb.json()["status"] == "Rolled Back"

    summary = client.get("/api/incidents/INC-2041/summary")
    assert summary.status_code == 200
    assert "INC-2041" in summary.json()["summary"]

    reset = client.post("/api/reset")
    assert reset.status_code == 200
    assert len(reset.json()["approvals"]) == 3


def test_dashboard_search_agents_evaluation_and_sse_stream(client: TestClient):
    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    assert dash.json()["kpis"]["awaiting_approval"] == 3

    filtered = client.get("/api/incidents", params={"q": "INC-2041", "status": "awaiting-approval"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1

    search = client.get("/api/search", params={"q": "prod-db-02"})
    assert search.status_code == 200
    assert len(search.json()["incidents"]) >= 1

    agents = client.get("/api/agents")
    assert agents.status_code == 200
    assert len(agents.json()["items"]) == 6

    ev = client.get("/api/evaluation", params={"suite": "runtime"})
    assert ev.status_code == 200
    assert len(ev.json()["scenarios"]) == 4

    sim = client.post(
        "/api/simulator/run",
        json={"scenario_key": "cpu-spike", "target_service": "web-03", "severity": "Medium", "require_human_approval": True},
    ).json()
    assert sim["status"] == "Resolved"
    stream = client.get(f"/api/simulator/stream/{sim['sim_id']}")
    assert stream.status_code == 200
    assert "data:" in stream.text


def test_phase1_bootstrap_notifications_dashboard_and_evaluation(client: TestClient):
    boot = client.get("/api/bootstrap")
    assert boot.status_code == 200
    payload = boot.json()

    # Notifications seeded & mark-all-read persists to SQLite
    assert len(payload["notifications"]) == 3
    assert any(not n["read"] for n in payload["notifications"])
    read_res = client.post("/api/notifications/read-all")
    assert read_res.status_code == 200
    assert read_res.json()["ok"] is True

    boot_after = client.get("/api/bootstrap").json()
    assert all(n["read"] is True for n in boot_after["notifications"])

    # DashboardStats computed live from SQLite
    stats = boot_after["dashboardStats"]
    assert len(stats["resolutionTrend"]) == 30
    assert stats["riskBreakdown"]["total"] > 0
    assert stats["awaitingApproval"] == 3

    # Evaluation KPIs and safety matrix reflect live SQLite state
    ev_run = client.post("/api/evaluation/run", params={"range": "7d", "suite": "all"})
    assert ev_run.status_code == 200
    ev_data = ev_run.json()
    assert ev_data["safety_matrix"]["total_actions"] == stats["riskBreakdown"]["total"]
    assert len(ev_data["scenarios"]) >= 8


def test_phase2_telemetry_ingest_autorollback_and_kb_create(client: TestClient):
    tel = client.get("/api/telemetry")
    assert tel.status_code == 200
    assert any(item["service"] == "prod-db-02" for item in tel.json()["items"])

    # 1. Custom alert ingestion -> autonomous low-risk resolution & real telemetry update
    ingest_ok = client.post(
        "/api/incidents/ingest",
        json={
            "title": "High CPU spike on web-03 ingress",
            "service": "web-03",
            "severity": "Medium",
            "raw_alerts": ["cpu_utilization > 96%"],
            "raw_logs": ["WARN worker threads pegged at 96%"],
            "require_human_approval": True,
            "simulate_validation_failure": False,
        },
    )
    assert ingest_ok.status_code == 200
    inc_ok = ingest_ok.json()["incident"]
    assert inc_ok["status"] == "Resolved"
    assert inc_ok["validation_passed"] is True
    assert inc_ok["telemetry"]["cpu_pct"] < 85.0

    # 2. Validation failure triggers automatic rollback & SRE escalation audit
    ingest_fail = client.post(
        "/api/incidents/ingest",
        json={
            "title": "CPU thrashing on api-gateway-canary",
            "service": "api-gateway-canary",
            "severity": "High",
            "raw_alerts": ["cpu_utilization > 96%", "p99 latency spike"],
            "raw_logs": ["ERROR threadpool queue saturated"],
            "require_human_approval": False,
            "simulate_validation_failure": True,
        },
    )
    assert ingest_fail.status_code == 200
    inc_fail = ingest_fail.json()["incident"]
    assert inc_fail["status"] == "Rolled Back"
    assert inc_fail["validation_passed"] is False

    # 3. Live KB creation & normalized category retrieval
    created_kb = client.post(
        "/api/kb",
        json={
            "category": "Runbook",
            "title": "RB-299: Envoy Upstream Pool Reset",
            "summary": "Drain overloaded Envoy upstream endpoints when 503s exceed 5%",
            "owner": "platform-edge",
        },
    )
    assert created_kb.status_code == 200
    doc_id = created_kb.json()["document"]["doc_id"]
    search_res = client.get("/api/kb", params={"q": "Envoy Upstream", "category": "Runbooks"})
    assert search_res.status_code == 200
    assert any(r["doc_id"] == doc_id for r in search_res.json()["results"])

    # 4. Simulator validation failure SSE stream reports rolled_back
    sim_fail = client.post(
        "/api/simulator/run",
        json={
            "scenario_key": "cpu-spike",
            "target_service": "web-03",
            "severity": "Medium",
            "require_human_approval": False,
            "simulate_validation_failure": True,
        },
    ).json()
    assert sim_fail["status"] == "Rolled Back"
    sse = client.get(f"/api/simulator/stream/{sim_fail['sim_id']}")
    assert sse.status_code == 200
    assert '"rolled_back": true' in sse.text

    # Audit hash chain remains cryptographically valid across all mutations
    verify = client.get("/api/audit/verify").json()
    assert verify["verified"] is True


def test_phase3_alertmanager_webhook_and_system_status(client: TestClient):
    boot = client.get("/api/bootstrap").json()
    assert "telemetry" in boot
    assert len(boot["telemetry"]) >= 6

    status = client.get("/api/system/status")
    assert status.status_code == 200
    st_json = status.json()
    assert st_json["webhook_url"] == "/api/webhooks/alertmanager"
    assert st_json["integrity"]["verified"] is True

    hook = client.post(
        "/api/webhooks/alertmanager",
        json={
            "receiver": "prometheus-prod",
            "status": "firing",
            "alerts": [
                {
                    "labels": {
                        "alertname": "HighCPUUtilization",
                        "service": "web-03",
                        "severity": "medium",
                    },
                    "annotations": {
                        "summary": "High CPU spike triggered by Prometheus Alertmanager",
                        "description": "cpu_utilization sustained > 96% on web-03",
                    },
                }
            ],
        },
    )
    assert hook.status_code == 200
    hk_json = hook.json()
    assert hk_json["ok"] is True
    assert hk_json["incident"]["status"] == "Resolved"
    assert hk_json["incident"]["service"] == "web-03"

    cfg = client.post("/api/system/gemini-key", json={"api_key": "", "model": "gemini-3.5-flash-lite"})
    assert cfg.status_code == 200
    assert cfg.json()["gemini_live"] is False


def test_phase4_real_host_metrics_and_sandbox_lifecycle(client: TestClient):
    # Real OS host telemetry endpoint
    host = client.get("/api/host/metrics")
    assert host.status_code == 200
    h_json = host.json()
    assert h_json["disk_total_gb"] > 0
    assert 0.0 <= h_json["disk_pct"] <= 100.0
    assert h_json["hostname"]

    # Reset sandbox first to clean state
    client.post("/api/sandbox/reset")

    # Inject real disk fault (writes 12 real .log.* files + dispatches gated incident)
    fault = client.post(
        "/api/sandbox/fault",
        json={
            "fault_type": "disk-full",
            "dispatch_incident": True,
            "require_human_approval": True,
        },
    )
    assert fault.status_code == 200
    fj = fault.json()
    assert fj["sandbox"]["archive_files"] == 12
    assert fj["incident"]["status"] == "Awaiting Approval"
    inc_id = fj["incident"]["incident_id"]

    # Operator approves -> real files on disk are purged while backup snapshot kept
    dec = client.post(f"/api/incidents/{inc_id}/decide", json={"action": "approve", "note": "Purge sandbox logs"})
    assert dec.status_code == 200
    assert dec.json()["incident_status"] == "Resolved"

    after_purge = client.get("/api/sandbox/status").json()
    assert after_purge["archive_files"] == 0
    assert after_purge["backup_files"] >= 12

    # Rollback restores the real files from backup
    rb = client.post(f"/api/incidents/{inc_id}/rollback", json={"actor": "Alex Kim"})
    assert rb.status_code == 200
    assert rb.json()["status"] == "Rolled Back"

    after_rb = client.get("/api/sandbox/status").json()
    assert after_rb["archive_files"] == 12

    # Final cleanup of sandbox files
    rst = client.post("/api/sandbox/reset").json()
    assert rst["sandbox"]["archive_files"] == 0
