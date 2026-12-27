"""Integration tests for AegisOps Agent Foundation & Agent 01 REST API."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import uuid

from fastapi.testclient import TestClient
import pytest

from agents.core.base import BaseAgent
from agents.core.config import AgentFoundationConfig
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentMetadata, AgentOutput
from agents.core.enums import AgentType, ExecutionStatus
from agents.core.exceptions import AgentExecutionError, AgentTimeoutError
from agents.core.registry import AgentRegistry
from agents.services.execution_service import AgentExecutionService, TrustedActor
from backend.app.db.migrations import rollback_agent_executions_migration, run_all_migrations


ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
ANALYST_EMAIL = "analyst@aegisops.test"
ANALYST_PW = "Timber-Valley-Beacon-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_agent_foundation.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-agent-foundation-32b")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-agent-foundation-32b"
    settings.auth_secret = settings.auth_jwt_secret
    settings.alertmanager_webhook_secret = "test-webhook-secret-aegisops"
    settings.webhook_secret = "test-webhook-secret-aegisops"
    settings.agents_enabled = True
    settings.triage_agent_enabled = True
    settings.agent_execution_timeout_seconds = 30.0
    settings.agent_max_payload_bytes = 65536
    settings.argon2_time_cost = 1
    settings.argon2_memory_cost = 8192
    settings.argon2_parallelism = 1
    rate_limiter.clear()

    from backend.app.db.seed import seed_database
    from backend.app.services.user_service import user_service

    seed_database(force=True)
    for name, email, pw, role in (
        ("Test Admin", ADMIN_EMAIL, ADMIN_PW, "ADMIN"),
        ("Test Operator", OPERATOR_EMAIL, OPERATOR_PW, "OPERATOR"),
        ("Test Analyst", ANALYST_EMAIL, ANALYST_PW, "ANALYST"),
        ("Test Viewer", VIEWER_EMAIL, VIEWER_PW, "VIEWER"),
    ):
        user_service.create_user(
            full_name=name,
            email=email,
            password=pw,
            role=role,
            is_active=True,
            must_change_password=False,
            created_by="pytest_fixture",
        )

    from backend.app.main import app

    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _snapshot_incident(client: TestClient, headers: dict[str, str], incident_id: str) -> dict:
    res = client.get(f"/api/incidents/{incident_id}", headers=headers)
    assert res.status_code == 200, res.text
    data = res.json()
    return {
        "status": data["status"],
        "severity": data["severity"],
        "assigned_agent": data["assigned_agent"],
        "agent_short": data["agent_short"],
        "summary_text": data["summary_text"],
    }


def test_agent_listing_and_detail_endpoints(client: TestClient):
    headers = _login(client, ADMIN_EMAIL, ADMIN_PW)

    listing = client.get("/api/agents", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    # Existing 6 fleet agents preserved
    assert len(body["items"]) == 6
    # Registered foundation agent exposed safely
    reg_ids = [r["agent_id"] for r in body["registered_agents"]]
    assert "triage_correlation" in reg_ids

    detail = client.get("/api/agents/triage_correlation", headers=headers)
    assert detail.status_code == 200
    d = detail.json()
    assert d["agent_id"] == "triage_correlation"
    assert d["version"] == "0.7.0"
    assert d["capabilities"] == [
        "input_validation",
        "execution_tracking",
        "incident_ingestion",
        "incident_normalization",
        "incident_classification",
        "rule_based_classification",
        "explainable_classification",
        "confidence_scoring",
        "severity_assessment",
        "priority_assessment",
        "impact_assessment",
        "urgency_assessment",
        "sla_evaluation",
        "explainable_assessment",
        "incident_deduplication",
        "incident_fingerprinting",
        "exact_duplicate_detection",
        "near_duplicate_detection",
        "similarity_scoring",
        "canonical_incident_recommendation",
        "explainable_deduplication",
        "incident_correlation",
        "temporal_correlation",
        "service_dependency_analysis",
        "topology_correlation",
        "incident_relationship_scoring",
        "incident_grouping",
        "cascading_failure_detection",
        "root_cause_candidate_ranking",
        "explainable_correlation",
    ]
    assert d["enabled"] is True
    assert d["foundation_stage"] is True
    assert d["health"]["ready"] is True

    missing = client.get("/api/agents/nonexistent_agent", headers=headers)
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "AGENT_NOT_FOUND"


def test_authorized_execution_persists_and_preserves_incident(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    operator_headers = _login(client, OPERATOR_EMAIL, OPERATOR_PW)

    before = _snapshot_incident(client, admin_headers, "INC-2041")

    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "1.0",
            "incident_id": "INC-2041",
            "source": "manual",
            "payload": {
                "title": "Database connection timeout",
                "description": "Application cannot connect to the database.",
            },
            "metadata": {"token": "should-be-redacted"},
        },
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["status"] == "SUCCEEDED"
    assert data["idempotent_replay"] is False
    out = data["output"]
    assert out["agent_id"] == "triage_correlation"
    assert out["agent_version"] == "0.7.0"
    assert out["confidence"] is None
    assert out["error"] is None
    assert out["result"]["input_validated"] is True
    assert out["result"]["triage_status"] == "not_implemented"
    assert out["result"]["classification"]["schema_version"] == "1.0"
    assert out["result"]["classification"]["classification_status"] in ("CLASSIFIED", "UNKNOWN", "AMBIGUOUS")
    assert out["result"]["severity_priority_assessment"]["schema_version"] == "1.0"
    assert out["result"]["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
    assert out["result"]["priority"] in ("P1", "P2", "P3", "P4", "P5", "UNKNOWN")
    assert out["result"]["correlated_incident_ids"] == []
    assert "Advanced triage capabilities are not implemented." in out["warnings"]
    assert out["duration_ms"] >= 0

    exec_id = data["execution_id"]
    fetched = client.get(f"/api/agents/executions/{exec_id}", headers=admin_headers)
    assert fetched.status_code == 200
    rec = fetched.json()
    assert rec["id"] == exec_id
    assert rec["status"] == "SUCCEEDED"
    assert rec["requested_by"] == ADMIN_EMAIL
    assert rec["input_data"]["metadata"]["token"] == "[REDACTED]"

    # Incident data unchanged
    after = _snapshot_incident(client, admin_headers, "INC-2041")
    assert after == before

    # Operator can also execute
    op_res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=operator_headers,
        json={
            "incident_id": "INC-2041",
            "payload": {"title": "Op test", "description": "Testing operator permission"},
        },
    )
    assert op_res.status_code == 200, op_res.text
    assert op_res.json()["status"] == "SUCCEEDED"

    # Audit chain remains intact and includes agent lifecycle events
    audit_check = client.get("/api/audit/verify", headers=admin_headers)
    assert audit_check.status_code == 200
    assert audit_check.json()["verified"] is True

    audit_list = client.get("/api/audit", headers=admin_headers, params={"q": exec_id})
    assert audit_list.status_code == 200
    assert audit_list.json()["total"] >= 2


def test_auth_rbac_and_viewer_sanitization(client: TestClient):
    payload = {
        "incident_id": "INC-2041",
        "payload": {"title": "RBAC check", "description": "Should be gated"},
    }
    # Unauthenticated rejected
    assert client.post("/api/agents/triage_correlation/execute", json=payload).status_code == 401
    assert client.get("/api/agents/executions").status_code == 401

    # Analyst & Viewer cannot execute
    analyst_headers = _login(client, ANALYST_EMAIL, ANALYST_PW)
    viewer_headers = _login(client, VIEWER_EMAIL, VIEWER_PW)
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)

    assert client.post("/api/agents/triage_correlation/execute", headers=analyst_headers, json=payload).status_code == 403
    assert client.post("/api/agents/triage_correlation/execute", headers=viewer_headers, json=payload).status_code == 403

    # Admin creates an execution; viewer sees sanitized projection
    exec_res = client.post("/api/agents/triage_correlation/execute", headers=admin_headers, json=payload)
    assert exec_res.status_code == 200
    exec_id = exec_res.json()["execution_id"]

    viewer_list = client.get("/api/agents/executions", headers=viewer_headers)
    assert viewer_list.status_code == 200
    assert viewer_list.json()["total"] >= 1
    viewer_item = next(i for i in viewer_list.json()["items"] if i["id"] == exec_id)
    assert viewer_item["sanitized"] is True
    assert viewer_item["input_data"] is None
    assert "requested_by" not in viewer_item

    viewer_detail = client.get(f"/api/agents/executions/{exec_id}", headers=viewer_headers)
    assert viewer_detail.status_code == 200
    assert viewer_detail.json()["sanitized"] is True


def test_missing_incident_malformed_input_and_disabled_agent(client: TestClient):
    from backend.app.config import settings

    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)

    # Missing incident
    missing_inc = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "incident_id": "INC-999999",
            "payload": {"title": "Missing", "description": "Does not exist"},
        },
    )
    assert missing_inc.status_code == 404
    assert missing_inc.json()["error"]["code"] == "INCIDENT_NOT_FOUND"

    # Malformed input (extra spoofed field)
    spoofed = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "incident_id": "INC-2041",
            "actor_role": "SUPERADMIN",
            "payload": {"title": "Spoof", "description": "Attempt"},
        },
    )
    assert spoofed.status_code == 422

    # Unsupported schema version
    bad_ver = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "9.0",
            "incident_id": "INC-2041",
            "payload": {"title": "Old", "description": "Unsupported"},
        },
    )
    assert bad_ver.status_code == 422

    # Oversized payload
    settings.agent_max_payload_bytes = 512
    oversized = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "incident_id": "INC-2041",
            "payload": {"title": "Big", "description": "x" * 2000},
        },
    )
    assert oversized.status_code == 400
    assert oversized.json()["error"]["code"] == "AGENT_INPUT_INVALID"
    settings.agent_max_payload_bytes = 65536

    # Disabled agent
    settings.triage_agent_enabled = False
    disabled = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "incident_id": "INC-2041",
            "payload": {"title": "Disabled", "description": "Should reject"},
        },
    )
    assert disabled.status_code == 503
    assert disabled.json()["error"]["code"] == "AGENT_DISABLED"


def test_idempotent_and_concurrent_duplicate_execution(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    idem_key = f"idem-{uuid.uuid4()}"
    headers = {**admin_headers, "Idempotency-Key": idem_key}
    body = {
        "incident_id": "INC-2041",
        "payload": {"title": "Concurrent test", "description": "Check duplicate protection"},
    }

    def _call():
        return client.post("/api/agents/triage_correlation/execute", headers=headers, json=body)

    with ThreadPoolExecutor(max_workers=5) as pool:
        responses = list(pool.map(lambda _i: _call(), range(5)))

    assert all(r.status_code == 200 for r in responses), [r.text for r in responses]
    exec_ids = {r.json()["execution_id"] for r in responses}
    assert len(exec_ids) == 1

    # Verify exactly 1 DB record persisted for this key
    listed = client.get(
        "/api/agents/executions",
        headers=admin_headers,
        params={"incident_id": "INC-2041", "per_page": 100},
    )
    assert listed.status_code == 200
    matching = [item for item in listed.json()["items"] if item.get("idempotency_key") == idem_key]
    assert len(matching) == 1


def test_non_admin_cannot_replay_another_users_idempotency_key(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    operator_headers = _login(client, OPERATOR_EMAIL, OPERATOR_PW)
    idem_key = f"shared-key-{uuid.uuid4()}"
    body = {
        "incident_id": "INC-2041",
        "payload": {"title": "Isolation", "description": "Cross-user key conflict"},
    }

    first = client.post(
        "/api/agents/triage_correlation/execute",
        headers={**admin_headers, "Idempotency-Key": idem_key},
        json=body,
    )
    assert first.status_code == 200

    second = client.post(
        "/api/agents/triage_correlation/execute",
        headers={**operator_headers, "Idempotency-Key": idem_key},
        json=body,
    )
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "AGENT_EXECUTION_CONFLICT"


def test_execution_failure_and_timeout_are_persisted(client: TestClient):
    class _CrashAgent(BaseAgent):
        def get_metadata(self) -> AgentMetadata:
            return AgentMetadata(
                agent_id="crash_agent",
                name="Crash Agent",
                agent_type=AgentType.CUSTOM,
                description="Raises runtime error.",
                version="0.1.0",
                capabilities=[],
            )

        def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
            raise RuntimeError("sensitive internal crash details")

    class _HangAgent(BaseAgent):
        def get_metadata(self) -> AgentMetadata:
            return AgentMetadata(
                agent_id="hang_agent",
                name="Hang Agent",
                agent_type=AgentType.CUSTOM,
                description="Exceeds timeout.",
                version="0.1.0",
                capabilities=[],
            )

        def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
            import time

            time.sleep(0.4)
            now = datetime.now(timezone.utc)
            return AgentOutput(
                execution_id=context.execution_id,
                agent_id="hang_agent",
                agent_version="0.1.0",
                incident_id=context.incident_id,
                status=ExecutionStatus.SUCCEEDED,
                started_at=context.started_at,
                completed_at=now,
                duration_ms=400,
            )

    class _CustomConfig(AgentFoundationConfig):
        def is_agent_enabled(self, agent_id: str) -> bool:
            return self.agents_enabled

    reg = AgentRegistry()
    reg.register(_CrashAgent())
    reg.register(_HangAgent())
    svc = AgentExecutionService(registry=reg)
    actor = TrustedActor(user_id="admin-1", identity=ADMIN_EMAIL, role="ADMIN")

    with pytest.raises(AgentExecutionError):
        svc.execute_agent(
            agent_id="crash_agent",
            request={"incident_id": "INC-2041", "payload": {}},
            actor=actor,
            config=_CustomConfig(agents_enabled=True, execution_timeout_seconds=5.0),
        )

    failed_list = svc.list_executions(actor=actor, agent_id="crash_agent")
    assert failed_list["total"] == 1
    assert failed_list["items"][0]["status"] == "FAILED"
    assert failed_list["items"][0]["error_code"] == "AGENT_EXECUTION_FAILED"
    assert "sensitive internal crash details" not in (failed_list["items"][0]["error_message"] or "")

    with pytest.raises(AgentTimeoutError):
        svc.execute_agent(
            agent_id="hang_agent",
            request={"incident_id": "INC-2041", "payload": {}},
            actor=actor,
            config=_CustomConfig(agents_enabled=True, execution_timeout_seconds=0.05),
        )

    timed_out_list = svc.list_executions(actor=actor, agent_id="hang_agent")
    assert timed_out_list["total"] == 1
    assert timed_out_list["items"][0]["status"] == "TIMED_OUT"
    assert timed_out_list["items"][0]["error_code"] == "AGENT_EXECUTION_TIMED_OUT"


def test_migration_v6_idempotent_and_rollback_compatible(tmp_path: Path):
    db_file = tmp_path / "migration_v6.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        run_all_migrations(conn)
        run_all_migrations(conn)  # idempotent re-run
        versions = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 6 in versions

        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "agent_executions" in tables

        rollback_agent_executions_migration(conn)
        conn.commit()
        tables_after = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "agent_executions" not in tables_after

        # Re-upgrade cleanly
        run_all_migrations(conn)
        tables_reup = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "agent_executions" in tables_reup
    finally:
        conn.close()
