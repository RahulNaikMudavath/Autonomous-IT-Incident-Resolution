"""Integration, security, persistence, and evaluation tests for Step 1.4."""

import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from agents.triage.assessment.evaluator import evaluate_dataset

ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_step_1_4.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-step14-min-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_CLASSIFICATION_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_ASSESSMENT_ENABLED", "true")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-step14-min-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
    settings.alertmanager_webhook_secret = "test-webhook-secret-aegisops"
    settings.webhook_secret = "test-webhook-secret-aegisops"
    settings.agents_enabled = True
    settings.triage_agent_enabled = True
    settings.triage_classification_enabled = True
    settings.triage_assessment_enabled = True
    settings.triage_assessment_min_confidence = 0.60
    settings.triage_assessment_high_confidence = 0.80
    settings.triage_assessment_min_evidence_coverage = 0.50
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


def test_api_assessment_rbac_persistence_and_incident_immutability(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    operator_headers = _login(client, OPERATOR_EMAIL, OPERATOR_PW)
    viewer_headers = _login(client, VIEWER_EMAIL, VIEWER_PW)

    # RBAC checks
    assert (
        client.post(
            "/api/agents/triage_correlation/execute",
            json={"incident_id": "INC-2031", "source": "database", "payload": {}},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/agents/triage_correlation/execute",
            headers=viewer_headers,
            json={"incident_id": "INC-2031", "source": "database", "payload": {}},
        ).status_code
        == 403
    )

    before = client.get("/api/incidents/INC-2031", headers=admin_headers).json()
    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=operator_headers,
        json={"schema_version": "1.0", "incident_id": "INC-2031", "source": "database", "payload": {}},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "SUCCEEDED"
    result = body["output"]["result"]
    assessment = result["severity_priority_assessment"]
    assert assessment["schema_version"] == "1.0"
    assert assessment["policy_version"] == "1.0.0"
    assert assessment["reported_severity"] == before["severity"]
    assert assessment["effective_severity"] is None
    assert result["severity"] == assessment["assessed_severity"]
    assert result["priority"] == assessment["priority"]
    assert result["correlated_incident_ids"] == []
    assert isinstance(assessment["requires_human_review"], bool)
    assert "sla" in assessment

    # Original DB record untouched
    after = client.get("/api/incidents/INC-2031", headers=admin_headers).json()
    assert after["severity"] == before["severity"]
    assert after["status"] == before["status"]
    assert after["title"] == before["title"]

    # Persisted in execution history
    exec_rec = client.get(f"/api/agents/executions/{body['execution_id']}", headers=admin_headers).json()
    assert exec_rec["output_data"]["result"]["severity_priority_assessment"]["policy_version"] == "1.0.0"


def test_api_supplemental_payload_cannot_trigger_critical_escalation(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "1.0",
            "incident_id": "INC-2039",
            "source": "manual",
            "payload": {
                "title": "Confirmed major data loss and ransomware detected",
                "description": "api_key=sk-super-secret-value-1234567890123456",
                "reported_severity": "Critical",
            },
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assessment = body["output"]["result"]["severity_priority_assessment"]
    assert not any(
        r["rule_id"] in ("ESC_MAJOR_DATA_LOSS", "ESC_CRITICAL_SECURITY_COMPROMISE")
        for r in assessment["applied_rules"]
    )
    assert "sk-super-secret-value" not in json.dumps(body)


def test_api_assessment_disabled_preserves_classification(client: TestClient):
    from backend.app.config import settings

    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    settings.triage_assessment_enabled = False
    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={"schema_version": "1.0", "incident_id": "INC-2041", "source": "database", "payload": {}},
    )
    assert res.status_code == 200, res.text
    result = res.json()["output"]["result"]
    assert result["classification"]["classification_status"] == "CLASSIFIED"
    assert result["classification"]["category"] == "STORAGE"
    assert result["severity_priority_assessment"]["assessment_status"] == "DISABLED"
    assert result["severity"] is None
    assert result["priority"] is None


def test_api_rejects_client_policy_injection(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "1.0",
            "incident_id": "INC-2031",
            "source": "manual",
            "payload": {
                "title": "Node memory pressure",
                "description": "Attempted policy override",
                "assessment_policy": {"enable_critical_escalations": False},
            },
        },
    )
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "AGENT_INPUT_INVALID"


def test_evaluation_datasets_and_metrics():
    fixtures_dir = Path(__file__).resolve().parent / "fixtures"
    dev_metrics = evaluate_dataset(fixtures_dir / "assessment_dev_dataset.json")
    eval_metrics = evaluate_dataset(fixtures_dir / "assessment_eval_dataset.json")

    assert dev_metrics["total_cases"] == 6
    assert eval_metrics["total_cases"] == 12
    assert eval_metrics["critical_recall"] == 1.0, eval_metrics["mismatches"]
    assert eval_metrics["false_critical_escalation_rate"] == 0.0, eval_metrics["mismatches"]
    assert eval_metrics["latency_median_ms"] >= 0.0
    assert eval_metrics["latency_p95_ms"] >= eval_metrics["latency_median_ms"]
