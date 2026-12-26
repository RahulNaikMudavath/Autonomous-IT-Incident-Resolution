import hashlib
import hmac
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_aegisops.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("ISOLATED_TEST_MODE", "false")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-phase2-min-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.isolated_test_mode = False
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-phase2-min-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
    settings.alertmanager_webhook_secret = "test-webhook-secret-aegisops"
    settings.webhook_secret = "test-webhook-secret-aegisops"
    settings.argon2_time_cost = 1
    settings.argon2_memory_cost = 8192
    settings.argon2_parallelism = 1
    rate_limiter.clear()

    from backend.app.db.seed import seed_database
    from backend.app.services.user_service import user_service

    seed_database(force=True)
    user_service.create_user(
        full_name="Test Administrator",
        email=ADMIN_EMAIL,
        password=ADMIN_PW,
        role="ADMIN",
        is_active=True,
        must_change_password=False,
        created_by="pytest_fixture",
    )
    user_service.create_user(
        full_name="Test Operator",
        email=OPERATOR_EMAIL,
        password=OPERATOR_PW,
        role="OPERATOR",
        is_active=True,
        must_change_password=False,
        created_by="pytest_fixture",
    )
    user_service.create_user(
        full_name="Test Viewer",
        email=VIEWER_EMAIL,
        password=VIEWER_PW,
        role="VIEWER",
        is_active=True,
        must_change_password=False,
        created_by="pytest_fixture",
    )

    from backend.app.api.routes import orchestrator

    orchestrator.gemini.configure("")

    from backend.app.main import app

    with TestClient(app) as c:
        yield c


def _auth_headers(client: TestClient, email: str = ADMIN_EMAIL, password: str = ADMIN_PW) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _webhook_signature(raw_body: bytes, secret: str = "test-webhook-secret-aegisops") -> dict[str, str]:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Aegis-Signature": f"sha256={digest}",
    }


def test_spa_index_and_bootstrap_state(client: TestClient):
    res = client.get("/")
    assert res.status_code == 200
    assert '<div id="root"></div>' in res.text

    assert client.get("/api/bootstrap").status_code == 401

    headers = _auth_headers(client, VIEWER_EMAIL, VIEWER_PW)
    boot = client.get("/api/bootstrap", headers=headers)
    assert boot.status_code == 200
    data = boot.json()
    assert len(data["incidents"]) == 16
    assert any(i["dateBucket"] == "30d" for i in data["incidents"])
    assert any(i["dateBucket"] == "7d" for i in data["incidents"])
    assert len(data["approvals"]) == 3
    assert len(data["agents"]) == 6
    assert len(data["kbDocs"]) >= 9
    assert data["integrity"]["verified"] is True
    assert data["execution_mode"] == "DEMO"


def test_policy_engine_enforces_least_privilege_and_risk_gates():
    from backend.app.services.policy import TOOL_POLICY_CATALOG, PolicyEngine

    policy = PolicyEngine("v2.4-strict")

    unauthorized = policy.evaluate(agent_id="triage", tool_name="ssh_purge_and_reload")
    assert not unauthorized.permitted
    assert unauthorized.requires_human_approval

    high_risk = policy.evaluate(agent_id="executor", tool_name="ssh_purge_and_reload")
    assert high_risk.permitted
    assert high_risk.risk_tier == "High"
    assert high_risk.requires_human_approval
    assert TOOL_POLICY_CATALOG["ssh_purge_and_reload"]["rollback_supported"] is True

    bypass_attempt = policy.evaluate(
        agent_id="executor",
        tool_name="ssh_purge_and_reload",
        require_human_approval_for_high_risk=False,
        execution_mode="DEMO",
        isolated_test_mode=False,
    )
    assert bypass_attempt.requires_human_approval is True
    assert bypass_attempt.bypass_blocked is True

    low_risk = policy.evaluate(agent_id="investigation", tool_name="query_logs")
    assert low_risk.permitted
    assert low_risk.risk_tier == "Low"
    assert not low_risk.requires_human_approval


def test_rag_retrieves_relevant_runbook(client: TestClient):
    headers = _auth_headers(client, VIEWER_EMAIL, VIEWER_PW)
    res = client.get("/api/kb", headers=headers, params={"q": "logrotate disk prod-db", "category": "All"})
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 1
    assert data["results"][0]["doc_id"] == "RB-104"

    filtered = client.get("/api/kb", headers=headers, params={"q": "disk", "category": "Historical Ticket"})
    assert filtered.status_code == 200
    assert all(r["category"] == "Historical Ticket" for r in filtered.json()["results"])


def test_audit_hash_chain_integrity_and_csv_export(client: TestClient):
    headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)
    verify = client.get("/api/audit/verify", headers=headers)
    assert verify.status_code == 200
    v_data = verify.json()
    assert v_data["verified"] is True
    assert v_data["total_events"] >= 10

    csv_res = client.get("/api/audit/export.csv", headers=headers)
    assert csv_res.status_code == 200
    assert "event_id,timestamp_utc,incident_id" in csv_res.text


def test_simulator_and_human_approval_workflow(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)
    sim_res = client.post(
        "/api/simulator/run",
        headers=admin_headers,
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
        headers=admin_headers,
        json={"action": "approve", "note": "Approved in pytest"},
    )
    assert dec_res.status_code == 200
    dec_json = dec_res.json()
    assert dec_json["incident_status"] == "Resolved"
    assert dec_json["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Validating", "Resolved"]
    assert isinstance(dec_json["ttr_seconds"], int)

    verify = client.get("/api/audit/verify", headers=admin_headers).json()
    assert verify["verified"] is True


def test_escalate_rollback_and_reset_endpoints(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    esc = client.post("/api/incidents/INC-2040/escalate", headers=admin_headers, json={"actor": "Alex Kim"})
    assert esc.status_code == 200
    assert esc.json()["status"] == "Escalated"

    rb = client.post("/api/incidents/INC-2039/rollback", headers=admin_headers, json={"actor": "Alex Kim"})
    assert rb.status_code == 200
    assert rb.json()["status"] == "Rolled Back"

    summary = client.get("/api/incidents/INC-2041/summary", headers=admin_headers)
    assert summary.status_code == 200
    assert "INC-2041" in summary.json()["summary"]

    reset = client.post("/api/reset", headers=admin_headers)
    assert reset.status_code == 200
    assert len(reset.json()["approvals"]) == 3


def test_dashboard_search_agents_evaluation_and_sse_stream(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    dash = client.get("/api/dashboard", headers=admin_headers)
    assert dash.status_code == 200
    assert dash.json()["kpis"]["awaiting_approval"] == 3

    filtered = client.get("/api/incidents", headers=admin_headers, params={"q": "INC-2041", "status": "awaiting-approval"})
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1

    search = client.get("/api/search", headers=admin_headers, params={"q": "prod-db-02"})
    assert search.status_code == 200
    assert len(search.json()["incidents"]) >= 1

    agents = client.get("/api/agents", headers=admin_headers)
    assert agents.status_code == 200
    assert len(agents.json()["items"]) == 6

    ev = client.get("/api/evaluation", headers=admin_headers, params={"suite": "runtime"})
    assert ev.status_code == 200
    assert len(ev.json()["scenarios"]) == 4

    sim = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={"scenario_key": "cpu-spike", "target_service": "web-03", "severity": "Medium", "require_human_approval": True},
    ).json()
    assert sim["status"] == "Resolved"
    stream = client.get(f"/api/simulator/stream/{sim['sim_id']}", headers=admin_headers)
    assert stream.status_code == 200
    assert "data:" in stream.text


def test_phase1_bootstrap_notifications_dashboard_and_evaluation(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    boot = client.get("/api/bootstrap", headers=admin_headers)
    assert boot.status_code == 200
    payload = boot.json()

    assert len(payload["notifications"]) == 3
    assert any(not n["read"] for n in payload["notifications"])
    read_res = client.post("/api/notifications/read-all", headers=admin_headers)
    assert read_res.status_code == 200
    assert read_res.json()["ok"] is True

    boot_after = client.get("/api/bootstrap", headers=admin_headers).json()
    assert all(n["read"] is True for n in boot_after["notifications"])

    stats = boot_after["dashboardStats"]
    assert len(stats["resolutionTrend"]) == 30
    assert stats["riskBreakdown"]["total"] > 0
    assert stats["awaitingApproval"] == 3

    ev_run = client.post("/api/evaluation/run", headers=admin_headers, params={"range": "7d", "suite": "all"})
    assert ev_run.status_code == 200
    ev_data = ev_run.json()
    assert ev_data["safety_matrix"]["total_actions"] == stats["riskBreakdown"]["total"]
    assert len(ev_data["scenarios"]) >= 8


def test_phase2_telemetry_ingest_autorollback_and_kb_create(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    tel = client.get("/api/telemetry", headers=admin_headers)
    assert tel.status_code == 200
    assert any(item["service"] == "prod-db-02" for item in tel.json()["items"])

    ingest_ok = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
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

    ingest_fail = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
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

    created_kb = client.post(
        "/api/kb",
        headers=admin_headers,
        json={
            "category": "Runbook",
            "title": "RB-299: Envoy Upstream Pool Reset",
            "summary": "Drain overloaded Envoy upstream endpoints when 503s exceed 5%",
            "owner": "platform-edge",
        },
    )
    assert created_kb.status_code == 200
    doc_id = created_kb.json()["document"]["doc_id"]
    search_res = client.get("/api/kb", headers=admin_headers, params={"q": "Envoy Upstream", "category": "Runbooks"})
    assert search_res.status_code == 200
    assert any(r["doc_id"] == doc_id for r in search_res.json()["results"])

    sim_fail = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={
            "scenario_key": "cpu-spike",
            "target_service": "web-03",
            "severity": "Medium",
            "require_human_approval": False,
            "simulate_validation_failure": True,
        },
    ).json()
    assert sim_fail["status"] == "Rolled Back"
    sse = client.get(f"/api/simulator/stream/{sim_fail['sim_id']}", headers=admin_headers)
    assert sse.status_code == 200
    assert '"rolled_back": true' in sse.text

    verify = client.get("/api/audit/verify", headers=admin_headers).json()
    assert verify["verified"] is True


def test_phase3_alertmanager_webhook_and_system_status(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    boot = client.get("/api/bootstrap", headers=admin_headers).json()
    assert "telemetry" in boot
    assert len(boot["telemetry"]) >= 6

    status = client.get("/api/system/status", headers=admin_headers)
    assert status.status_code == 200
    st_json = status.json()
    assert st_json["webhook_url"] == "/api/webhooks/alertmanager"
    assert st_json["integrity"]["verified"] is True

    raw_payload = json.dumps(
        {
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
        }
    ).encode("utf-8")
    hook = client.post(
        "/api/webhooks/alertmanager",
        headers=_webhook_signature(raw_payload),
        content=raw_payload,
    )
    assert hook.status_code == 200
    hk_json = hook.json()
    assert hk_json["ok"] is True
    assert hk_json["deduplicated"] is False
    assert hk_json["incident"]["status"] == "Resolved"
    assert hk_json["incident"]["service"] == "web-03"

    cfg = client.post(
        "/api/system/gemini-key",
        headers=admin_headers,
        json={"api_key": "", "model": "gemini-3.5-flash-lite"},
    )
    assert cfg.status_code == 200
    assert cfg.json()["gemini_live"] is False


def test_phase4_real_host_metrics_and_sandbox_lifecycle(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    host = client.get("/api/host/metrics", headers=admin_headers)
    assert host.status_code == 200
    h_json = host.json()
    assert h_json["disk_total_gb"] > 0
    assert 0.0 <= h_json["disk_pct"] <= 100.0
    assert h_json["hostname"]

    mode_res = client.post("/api/system/execution-mode", headers=admin_headers, json={"execution_mode": "SANDBOX"})
    assert mode_res.status_code == 200
    assert mode_res.json()["execution_mode"] == "SANDBOX"

    client.post("/api/sandbox/reset", headers=admin_headers)

    fault = client.post(
        "/api/sandbox/fault",
        headers=admin_headers,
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

    dec = client.post(
        f"/api/incidents/{inc_id}/decide",
        headers=admin_headers,
        json={"action": "approve", "note": "Purge sandbox logs"},
    )
    assert dec.status_code == 200
    assert dec.json()["incident_status"] == "Resolved"

    after_purge = client.get("/api/sandbox/status", headers=admin_headers).json()
    assert after_purge["archive_files"] == 0
    assert after_purge["backup_files"] >= 12

    rb = client.post(f"/api/incidents/{inc_id}/rollback", headers=admin_headers, json={"actor": "Alex Kim"})
    assert rb.status_code == 200
    assert rb.json()["status"] == "Rolled Back"

    after_rb = client.get("/api/sandbox/status", headers=admin_headers).json()
    assert after_rb["archive_files"] == 12

    rst = client.post("/api/sandbox/reset", headers=admin_headers).json()
    assert rst["sandbox"]["archive_files"] == 0


def test_authentication_and_rbac_enforced(client: TestClient):
    protected_posts = [
        ("post", "/api/reset", None),
        ("post", "/api/sandbox/fault", {"fault_type": "disk-full", "dispatch_incident": False}),
        ("post", "/api/sandbox/reset", None),
        ("post", "/api/system/gemini-key", {"api_key": ""}),
        ("post", "/api/system/execution-mode", {"execution_mode": "DEMO"}),
        ("post", "/api/incidents/INC-2041/decide", {"action": "approve"}),
        ("post", "/api/incidents/INC-2041/escalate", {}),
        ("post", "/api/incidents/INC-2039/rollback", {}),
        ("post", "/api/simulator/run", {"scenario_key": "cpu-spike", "target_service": "web-03"}),
        ("post", "/api/incidents/ingest", {"title": "CPU", "service": "web-03"}),
    ]
    for method, path, body in protected_posts:
        res = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
        assert res.status_code == 401, f"Expected 401 for unauthenticated {path}, got {res.status_code}"

    # Read endpoints must also require authentication in Phase 2.1
    assert client.get("/api/bootstrap").status_code == 401
    assert client.get("/api/audit").status_code == 401
    assert client.get("/api/users").status_code == 401

    bad_login = client.post("/api/auth/login", json={"email": OPERATOR_EMAIL, "password": "wrong-password-long-enough"})
    assert bad_login.status_code == 401

    viewer_headers = _auth_headers(client, VIEWER_EMAIL, VIEWER_PW)
    me = client.get("/api/auth/me", headers=viewer_headers)
    assert me.status_code == 200
    assert me.json()["role"] == "VIEWER"
    assert client.post("/api/incidents/INC-2041/decide", headers=viewer_headers, json={"action": "approve"}).status_code == 403
    assert client.post("/api/reset", headers=viewer_headers).status_code == 403
    assert client.get("/api/users", headers=viewer_headers).status_code == 403

    # Step 2.1 Interim Safety: sensitive operational mutations restricted to ADMIN until Step 2.2
    op_headers = _auth_headers(client, OPERATOR_EMAIL, OPERATOR_PW)
    assert client.post("/api/reset", headers=op_headers).status_code == 403
    assert client.post("/api/system/gemini-key", headers=op_headers, json={"api_key": ""}).status_code == 403
    assert client.post("/api/system/execution-mode", headers=op_headers, json={"execution_mode": "SANDBOX"}).status_code == 403
    assert client.post("/api/sandbox/fault", headers=op_headers, json={"fault_type": "disk-full", "dispatch_incident": False}).status_code == 403
    assert client.post("/api/incidents/INC-2041/decide", headers=op_headers, json={"action": "approve"}).status_code == 403
    assert client.get("/api/users", headers=op_headers).status_code == 403

    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)
    dec = client.post(
        "/api/incidents/INC-2041/decide",
        headers=admin_headers,
        json={"action": "approve", "actor": "spoofed-attacker"},
    )
    assert dec.status_code == 200
    assert "spoofed-attacker" not in json.dumps(dec.json())


def test_client_cannot_bypass_high_risk_approval_outside_isolated_test_mode(client: TestClient):
    from backend.app.config import settings

    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    sim_bypass = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={
            "scenario_key": "disk-full",
            "target_service": "prod-db-02",
            "severity": "Critical",
            "require_human_approval": False,
        },
    )
    assert sim_bypass.status_code == 200
    sb_json = sim_bypass.json()
    assert sb_json["status"] == "Awaiting Approval"
    assert sb_json["approval_id"] is not None
    audit_events = client.get("/api/audit", headers=admin_headers).json()["items"]
    assert any(
        ev["incident_id"] == sb_json["incident_id"] and "bypass" in ev["details"].lower()
        for ev in audit_events
    )

    ing_bypass = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
        json={
            "title": "Critical database disk saturation",
            "service": "prod-db-02",
            "severity": "Critical",
            "raw_alerts": ["disk_usage > 95% on /var/lib/postgresql"],
            "raw_logs": ["ERROR No space left on device"],
            "require_human_approval": False,
        },
    )
    assert ing_bypass.status_code == 200
    assert ing_bypass.json()["incident"]["status"] == "Awaiting Approval"

    settings.isolated_test_mode = True
    try:
        iso_sim = client.post(
            "/api/simulator/run",
            headers=admin_headers,
            json={
                "scenario_key": "disk-full",
                "target_service": "prod-db-02",
                "severity": "High",
                "require_human_approval": False,
            },
        )
        assert iso_sim.status_code == 200
        assert iso_sim.json()["status"] == "Resolved"
    finally:
        settings.isolated_test_mode = False


def test_execution_errors_timeouts_partial_failures_and_validation_failures(client: TestClient):
    from backend.app.api.routes import orchestrator

    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    sim1 = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={
            "scenario_key": "disk-full",
            "target_service": "prod-db-02",
            "severity": "High",
            "require_human_approval": True,
        },
    ).json()
    dec1 = client.post(
        f"/api/incidents/{sim1['incident_id']}/decide",
        headers=admin_headers,
        json={"action": "approve", "simulate_execution_failure": "tool_error"},
    )
    assert dec1.status_code == 200
    j1 = dec1.json()
    assert j1["incident_status"] == "Rolled Back"
    assert j1["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Failed", "Rolled Back"]
    assert j1["validation_passed"] is False

    sim2 = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={
            "scenario_key": "service-crash",
            "target_service": "payments-api",
            "severity": "Critical",
            "require_human_approval": True,
        },
    ).json()
    dec2 = client.post(
        f"/api/incidents/{sim2['incident_id']}/decide",
        headers=admin_headers,
        json={"action": "approve", "simulate_execution_failure": "timeout"},
    )
    assert dec2.status_code == 200
    j2 = dec2.json()
    assert j2["incident_status"] == "Escalated"
    assert j2["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Failed", "Escalated"]
    assert j2["incident_status"] != "Resolved"

    sim3 = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={
            "scenario_key": "disk-full",
            "target_service": "prod-db-02",
            "severity": "High",
            "require_human_approval": True,
        },
    ).json()
    dec3 = client.post(
        f"/api/incidents/{sim3['incident_id']}/decide",
        headers=admin_headers,
        json={"action": "approve", "simulate_validation_failure": True},
    )
    assert dec3.status_code == 200
    j3 = dec3.json()
    assert j3["incident_status"] == "Rolled Back"
    assert j3["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Validating", "Failed", "Rolled Back"]

    replay = client.post(
        f"/api/incidents/{sim3['incident_id']}/decide",
        headers=admin_headers,
        json={"action": "approve"},
    )
    assert replay.status_code in (404, 409)

    ing_partial = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
        json={
            "title": "CPU spike on web-03",
            "service": "web-03",
            "severity": "Medium",
            "raw_alerts": ["cpu_utilization > 96%"],
            "raw_logs": ["WARN worker threads saturated"],
            "require_human_approval": False,
        },
    ).json()
    partial_inc_id = ing_partial["incident"]["incident_id"]
    from backend.app.db.database import db_session

    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
            VALUES (?, 99, '99. Secondary canary scale verification', 'Low', 'k8s_scale', 'Auto-approved by policy', 'Restore prior replica count', 'Auto-Approved')
            """,
            (partial_inc_id,),
        )
        conn.execute("UPDATE remediation_steps SET status = 'Auto-Approved' WHERE incident_id = ?", (partial_inc_id,))
        steps = conn.execute(
            "SELECT * FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
            (partial_inc_id,),
        ).fetchall()

    partial_result = orchestrator._execute_and_validate_steps(
        inc_id=partial_inc_id,
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=[dict(r) for r in steps if r["step_order"] >= 2],
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Administrator",
        simulate_validation_failure=False,
        simulate_execution_failure="tool_error",
        simulate_execution_failure_step=2,
    )
    assert partial_result["status"] == "Rolled Back"
    assert partial_result["transitions"] == ["Executing", "Failed", "Rolled Back"]


def test_execution_modes_unknown_incident_classification_and_rollback_safety(client: TestClient):
    admin_headers = _auth_headers(client, ADMIN_EMAIL, ADMIN_PW)

    unk = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
        json={
            "title": "Mysterious BGP flap on edge-router-07",
            "service": "edge-router-07",
            "severity": "High",
            "raw_alerts": ["bgp_peer_session_reset"],
            "raw_logs": ["WARN peer ASN 64512 state Idle"],
            "require_human_approval": False,
        },
    )
    assert unk.status_code == 200
    unk_inc = unk.json()["incident"]
    assert unk_inc["status"] == "Escalated"
    assert unk_inc["classification"] == "unsupported"
    assert unk_inc["validation_passed"] is False

    rb_unk = client.post(f"/api/incidents/{unk_inc['incident_id']}/rollback", headers=admin_headers, json={})
    assert rb_unk.status_code == 200
    assert rb_unk.json()["status"] == "Escalated"

    bad_sim = client.post(
        "/api/simulator/run",
        headers=admin_headers,
        json={"scenario_key": "unknown-scenario", "target_service": "edge-router-07"},
    )
    assert bad_sim.status_code == 400

    set_live = client.post("/api/system/execution-mode", headers=admin_headers, json={"execution_mode": "LIVE"})
    assert set_live.status_code == 200
    assert set_live.json()["execution_mode"] == "LIVE"

    live_inc = client.post(
        "/api/incidents/ingest",
        headers=admin_headers,
        json={
            "title": "CPU spike while LIVE mode active",
            "service": "web-03",
            "severity": "Medium",
            "raw_alerts": ["cpu_utilization > 96%"],
            "raw_logs": ["WARN cpu high"],
            "require_human_approval": False,
        },
    )
    assert live_inc.status_code == 200
    assert live_inc.json()["incident"]["status"] == "Escalated"
    assert live_inc.json()["incident"]["status"] != "Resolved"

    assert client.post("/api/system/execution-mode", headers=admin_headers, json={"execution_mode": "DEMO"}).status_code == 200


def test_webhook_authentication_and_deduplication(client: TestClient):
    payload_bytes = json.dumps(
        {
            "receiver": "prometheus-prod",
            "status": "firing",
            "alerts": [
                {
                    "fingerprint": "fp-cpu-web03-001",
                    "labels": {
                        "alertname": "HighCPUUtilization",
                        "service": "web-03",
                        "severity": "medium",
                    },
                    "annotations": {
                        "summary": "CPU threshold exceeded on web-03",
                        "description": "cpu_utilization sustained > 96%",
                    },
                }
            ],
        }
    ).encode("utf-8")

    unauth = client.post("/api/webhooks/alertmanager", content=payload_bytes, headers={"Content-Type": "application/json"})
    assert unauth.status_code == 401

    bad_sig = client.post(
        "/api/webhooks/alertmanager",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-Aegis-Signature": "sha256=deadbeef"},
    )
    assert bad_sig.status_code == 401

    first = client.post(
        "/api/webhooks/alertmanager",
        content=payload_bytes,
        headers=_webhook_signature(payload_bytes),
    )
    assert first.status_code == 200
    f_json = first.json()
    assert f_json["ok"] is True
    assert f_json["deduplicated"] is False
    created_inc_id = f_json["incident"]["incident_id"]

    second = client.post(
        "/api/webhooks/alertmanager",
        content=payload_bytes,
        headers=_webhook_signature(payload_bytes),
    )
    assert second.status_code == 200
    s_json = second.json()
    assert s_json["ok"] is True
    assert s_json["deduplicated"] is True
    assert s_json["incident_id"] == created_inc_id


def test_non_destructive_database_migration_preserves_incidents(tmp_path: Path):
    legacy_db = tmp_path / "legacy_pre_phase1.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.executescript(
        """
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Investigating','Awaiting Approval','Resolved','Rolled Back','Escalated')),
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE remediation_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL,
            step_order INTEGER NOT NULL,
            title TEXT NOT NULL,
            risk_tier TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            policy_label TEXT NOT NULL,
            rollback_spec TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Pending','Approved','Auto-Approved','Needs Approval','Executed','Rejected','Rolled Back'))
        );
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at)
        VALUES ('INC-LEGACY-1', 'Historical outage preserved across upgrade', 'billing-api', 'billing-01', 'High', 'Resolved', 'Validation', 'validator-01', '2026-01-01T00:00:00+00:00');
        INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
        VALUES ('INC-LEGACY-1', 1, '1. Verify service', 'Low', 'health_probe', 'Auto', 'None', 'Executed');
        """
    )
    conn.commit()
    conn.close()

    from backend.app.config import settings
    from backend.app.db.database import init_db

    prev_db = settings.database_path
    settings.database_path = str(legacy_db)
    try:
        init_db()
        migrated = sqlite3.connect(str(legacy_db))
        migrated.row_factory = sqlite3.Row
        row = migrated.execute("SELECT id, title, status, execution_mode, alert_fingerprint FROM incidents WHERE id = 'INC-LEGACY-1'").fetchone()
        assert row is not None
        assert row["title"] == "Historical outage preserved across upgrade"
        assert row["execution_mode"] == "DEMO"

        step = migrated.execute("SELECT title, status FROM remediation_steps WHERE incident_id = 'INC-LEGACY-1'").fetchone()
        assert step is not None
        assert step["status"] == "Executed"

        migrated.execute("UPDATE incidents SET status = 'Validating' WHERE id = 'INC-LEGACY-1'")
        migrated.execute("UPDATE remediation_steps SET status = 'Failed' WHERE incident_id = 'INC-LEGACY-1'")
        migrated.commit()
        migrated.close()
    finally:
        settings.database_path = prev_db
