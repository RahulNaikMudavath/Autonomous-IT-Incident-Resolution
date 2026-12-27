"""Automated tests for Agent 01 — Step 1.2: Incident Ingestion & Normalization."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from agents.core.exceptions import AgentIncidentNotFoundError, AgentInputValidationError
from agents.triage.ingestion import IncidentIngestionService
from agents.triage.normalizer import (
    normalize_reported_severity,
    normalize_source,
    normalize_timestamp_utc,
    validate_nesting_depth,
)
from agents.triage.schemas import NormalizedIncident


ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
ANALYST_EMAIL = "analyst@aegisops.test"
ANALYST_PW = "Timber-Valley-Beacon-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


class _FakeRepo:
    def __init__(self, rows: dict[str, dict] | None = None) -> None:
        self.rows = rows or {}

    def get_incident_by_id(self, incident_id: str):
        return self.rows.get(incident_id)


def _sample_db_incident() -> dict:
    return {
        "id": "INC-2041",
        "title": "Disk usage at 94% on prod-db-02",
        "service": "prod-db-02",
        "service_detail": "prod-db-02 (PostgreSQL Primary)",
        "severity": "High",
        "status": "Awaiting Approval",
        "assigned_agent": "Remediation Planner",
        "opened_at": "2026-12-07 19:04:12 UTC",
        "execution_mode": "DEMO",
        "alert_fingerprint": "fp-db-2041",
        "is_simulated": 0,
        "summary_text": "Logrotate permission drift on /var/log/postgresql.",
        "evidence_json": (
            '{"logs":[{"line":"19:03:41 [logrotate] ERROR skipping due to permissions"}],'
            '"metrics":[{"label":"/var/log Used","value":"94.2%"}],'
            '"runbook":{"id":"RB-104"}}'
        ),
    }


def _strip_volatile(norm: NormalizedIncident) -> dict:
    d = norm.model_dump()
    d.pop("received_at", None)
    return d


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_step_1_2.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-step12-min-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-step12-min-32-bytes"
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


def test_database_incident_normalization_and_trusted_field_protection():
    db_row = _sample_db_incident()
    svc = IncidentIngestionService(repository=_FakeRepo({"INC-2041": db_row}))

    norm = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="database",
        payload={
            "title": "Spoofed title",
            "service": "spoofed-service",
            "status": "Resolved",
            "severity": "Low",
            "host": "prod-db-02.internal",
        },
    )
    assert norm.source == "database"
    assert norm.incident_id == "INC-2041"
    assert norm.title == db_row["title"]
    assert norm.service == "prod-db-02"
    assert norm.status == "Awaiting Approval"
    assert norm.reported_severity == "High"
    assert norm.occurred_at == "2026-12-07T19:04:12Z"
    assert norm.source_event_id == "fp-db-2041"
    assert norm.host == "prod-db-02.internal"
    assert norm.annotations["runbook_id"] == "RB-104"
    assert len(norm.metrics) == 1
    assert len(norm.logs) == 1
    assert "incident_id" in norm.metadata["authoritative_db_fields"]
    assert "status" in norm.metadata["authoritative_db_fields"]
    assert any("ignored" in w for w in norm.normalization_warnings)

    # Missing database record raises AgentIncidentNotFoundError
    with pytest.raises(AgentIncidentNotFoundError):
        svc.ingest_and_normalize(incident_id="INC-MISSING", source="database", payload={})


def test_manual_normalization_unicode_and_missing_optional_fields():
    svc = IncidentIngestionService(repository=_FakeRepo())
    norm = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="manual",
        payload={
            "title": "  Café database timeout — 日本語テスト  ",
            "description": "  Line 1  \r\n  Line 2 with émojis 🔥  ",
            "reported_severity": "sev2",
            "occurred_at": "2026-12-26T15:30:00+05:30",
        },
    )
    assert norm.title == "Café database timeout — 日本語テスト"
    assert norm.description == "Line 1\nLine 2 with émojis 🔥"
    assert norm.reported_severity == "High"
    assert norm.occurred_at == "2026-12-26T10:00:00Z"
    assert "service" in norm.missing_fields
    assert "host" in norm.missing_fields
    assert "environment" in norm.missing_fields
    assert "alert_name" in norm.missing_fields


def test_alertmanager_single_and_multiple_alerts_normalization():
    svc = IncidentIngestionService(repository=_FakeRepo())
    payload = {
        "receiver": "aegisops-ops",
        "status": "firing",
        "groupKey": "group-disk-db",
        "commonLabels": {"env": "prod", "team": "db-sre"},
        "commonAnnotations": {"runbook": "https://runbooks.example/disk"},
        "alerts": [
            {
                "status": "firing",
                "fingerprint": "fp-1",
                "startsAt": "2026-12-26T12:00:00+02:00",
                "labels": {
                    "alertname": "HighDiskUsage",
                    "service": "prod-db-02",
                    "instance": "db-02:9100",
                    "severity": "critical",
                },
                "annotations": {
                    "summary": "Disk at 95% on prod-db-02",
                    "description": "Mount /var/log exceeded 95% threshold",
                },
            },
            {
                "status": "firing",
                "fingerprint": "fp-2",
                "startsAt": "2026-12-26T09:50:00Z",
                "labels": {
                    "alertname": "HighInodeUsage",
                    "service": "prod-db-02",
                    "instance": "db-02:9100",
                    "severity": "warning",
                },
                "annotations": {
                    "summary": "Inodes at 91%",
                    "description": "Mount /var/log inode pressure",
                },
            },
        ],
    }

    norm = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="alertmanager",
        payload=payload,
    )
    assert norm.source == "alertmanager"
    assert norm.source_event_id == "fp-1"
    assert norm.alert_name == "HighDiskUsage"
    assert norm.service == "prod-db-02"
    assert norm.host == "db-02:9100"
    assert norm.environment == "prod"
    assert norm.reported_severity == "Critical"
    assert norm.occurred_at == "2026-12-26T09:50:00Z"  # earliest startsAt
    assert "(+1 more alert)" in norm.title
    assert norm.metadata["alert_count"] == 2
    assert len(norm.metadata["alerts"]) == 2
    assert any("Conflicting label values" in w for w in norm.normalization_warnings)
    assert any("all alerts were preserved" in w for w in norm.normalization_warnings)

    # Empty alerts list rejected
    with pytest.raises(AgentInputValidationError):
        svc.ingest_and_normalize(
            incident_id="INC-2041",
            source="alertmanager",
            payload={"status": "firing", "alerts": []},
        )


def test_generic_webhook_and_simulation_normalization():
    svc = IncidentIngestionService(repository=_FakeRepo())

    webhook_norm = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="generic_webhook",
        payload={
            "summary": "API latency spike",
            "message": "P99 latency > 2000ms",
            "component": "checkout-api",
            "hostname": "checkout-03",
            "env": "staging",
            "level": "warn",
            "event_id": "wh-evt-42",
            "timestamp": "2026-12-26T10:15:00Z",
            "custom_vendor_code": "V-991",
            "api_key": "sk-super-secret-value-1234567890",
            "metrics": {"p99_ms": 2150, "error_rate": 1.2},
            "tags": ["latency", "checkout"],
        },
    )
    assert webhook_norm.source == "webhook"
    assert webhook_norm.title == "API latency spike"
    assert webhook_norm.service == "checkout-api"
    assert webhook_norm.host == "checkout-03"
    assert webhook_norm.environment == "staging"
    assert webhook_norm.reported_severity == "Medium"
    assert webhook_norm.source_event_id == "wh-evt-42"
    assert webhook_norm.metadata["unmapped_fields"]["custom_vendor_code"] == "V-991"
    assert webhook_norm.metadata["unmapped_fields"]["api_key"] == "[REDACTED]"
    assert webhook_norm.metrics == [
        {"name": "error_rate", "value": 1.2},
        {"name": "p99_ms", "value": 2150},
    ]

    sim_norm = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="simulator",
        payload={
            "scenario_key": "disk-full",
            "target_service": "prod-db-02",
            "severity": "High",
            "simulation_id": "SIM-101",
            "description": "Simulated disk saturation",
            "require_human_approval": True,
        },
    )
    assert sim_norm.source == "simulation"
    assert sim_norm.title == "Simulated scenario: disk-full"
    assert sim_norm.service == "prod-db-02"
    assert sim_norm.alert_name == "disk-full"
    assert sim_norm.reported_severity == "High"
    assert sim_norm.metadata["simulated"] is True
    assert sim_norm.metadata["require_human_approval"] is True


def test_unsupported_source_invalid_required_and_nesting_depth():
    svc = IncidentIngestionService(repository=_FakeRepo())

    with pytest.raises(AgentInputValidationError):
        normalize_source("pagerduty_unknown")

    with pytest.raises(AgentInputValidationError):
        svc.ingest_and_normalize(
            incident_id="INC-2041",
            source="unsupported_xyz",
            payload={"title": "x", "description": "y"},
        )

    with pytest.raises(AgentInputValidationError):
        svc.ingest_and_normalize(
            incident_id="INC-2041",
            source="webhook",
            payload={"description": "missing title"},
        )

    # Exceed nesting depth limit
    deep: dict = {"leaf": "ok"}
    for _ in range(12):
        deep = {"nested": deep}
    with pytest.raises(AgentInputValidationError):
        validate_nesting_depth(deep)
    with pytest.raises(AgentInputValidationError):
        svc.ingest_and_normalize(
            incident_id="INC-2041",
            source="webhook",
            payload={"title": "Deep", "metadata": deep},
        )


def test_timestamp_and_severity_normalization_rules():
    warnings: list[str] = []
    assert normalize_timestamp_utc("2026-12-26T15:30:00+05:30") == "2026-12-26T10:00:00Z"
    assert normalize_timestamp_utc("2026-12-07 19:04:12 UTC") == "2026-12-07T19:04:12Z"
    assert normalize_timestamp_utc("2026-12-26T10:00:00", warnings=warnings) == "2026-12-26T10:00:00Z"
    assert any("Naive timestamp" in w for w in warnings)
    assert normalize_timestamp_utc("not-a-timestamp", warnings=warnings) is None
    assert any("Unparseable timestamp" in w for w in warnings)

    assert normalize_reported_severity("p1") == "Critical"
    assert normalize_reported_severity("MAJOR") == "High"
    assert normalize_reported_severity("warn") == "Medium"
    assert normalize_reported_severity("informational") == "Low"

    sev_meta: dict = {}
    sev_warnings: list[str] = []
    assert normalize_reported_severity("mystery-level", warnings=sev_warnings, metadata=sev_meta) is None
    assert sev_meta["raw_reported_severity"] == "mystery-level"
    assert any("Unrecognized reported severity" in w for w in sev_warnings)


def test_deterministic_normalization_and_secret_redaction():
    svc = IncidentIngestionService(repository=_FakeRepo())
    norm_a = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="webhook",
        payload={
            "title": "  Redis timeout  ",
            "description": "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig failed",
            "labels": {"z": "1", "a": "2", "password": "pw123"},
            "annotations": {"note": "token=inline-secret-abc"},
            "timestamp": "2026-12-26T12:00:00+02:00",
        },
    )
    norm_b = svc.ingest_and_normalize(
        incident_id="INC-2041",
        source="webhook",
        payload={
            "title": "Redis   timeout",
            "description": "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig failed",
            "labels": {"a": "2", "password": "pw123", "z": "1"},
            "annotations": {"note": "token=inline-secret-abc"},
            "timestamp": "2026-12-26T10:00:00Z",
        },
    )
    assert _strip_volatile(norm_a) == _strip_volatile(norm_b)
    assert norm_a.labels["password"] == "[REDACTED]"
    assert "eyJhbGciOiJIUzI1NiJ9" not in norm_a.description
    assert "inline-secret-abc" not in norm_a.annotations["note"]


def test_api_step_1_2_end_to_end_persistence_rbac_and_immutability(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    analyst_headers = _login(client, ANALYST_EMAIL, ANALYST_PW)
    viewer_headers = _login(client, VIEWER_EMAIL, VIEWER_PW)

    before = client.get("/api/incidents/INC-2041", headers=admin_headers).json()

    # Unauthorized roles rejected
    assert (
        client.post(
            "/api/agents/triage_correlation/execute",
            headers=analyst_headers,
            json={"incident_id": "INC-2041", "source": "database", "payload": {}},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/agents/triage_correlation/execute",
            headers=viewer_headers,
            json={"incident_id": "INC-2041", "source": "database", "payload": {}},
        ).status_code
        == 403
    )

    # Execute Alertmanager ingestion via Agent 01 with conflicting service/status
    exec_res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "1.0",
            "incident_id": "INC-2041",
            "source": "alertmanager",
            "payload": {
                "status": "resolved",
                "receiver": "aegisops",
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "fp-live-1",
                        "startsAt": "2026-12-26T15:30:00+05:30",
                        "labels": {
                            "alertname": "HighDiskUsage",
                            "service": "spoofed-service",
                            "instance": "prod-db-02:9100",
                            "env": "prod",
                            "severity": "critical",
                        },
                        "annotations": {
                            "summary": "Disk at 94% on prod-db-02",
                            "description": "password=do-not-store-me",
                        },
                    }
                ],
            },
        },
    )
    assert exec_res.status_code == 200, exec_res.text
    body = exec_res.json()
    assert body["status"] == "SUCCEEDED"
    result = body["output"]["result"]
    assert result["input_validated"] is True
    assert result["normalization_status"] == "partial"
    assert result["triage_status"] == "not_implemented"
    assert result["classification"]["schema_version"] == "1.0"
    assert result["classification"]["taxonomy_version"] == "1.0.0"
    assert result["classification"]["classification_status"] in ("CLASSIFIED", "UNKNOWN", "AMBIGUOUS")
    assert result["severity_priority_assessment"]["schema_version"] == "1.0"
    assert result["severity"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
    assert result["priority"] in ("P1", "P2", "P3", "P4", "P5", "UNKNOWN")
    assert result["correlated_incident_ids"] == []
    assert body["output"]["confidence"] is None

    norm = result["normalized_incident"]
    # Trusted DB values preserved over conflicting payload values!
    assert norm["incident_id"] == "INC-2041"
    assert norm["service"] == before["service"]
    assert norm["status"] == before["status"]
    assert norm["reported_severity"] == before["severity"]
    assert norm["occurred_at"] == "2026-12-26T10:00:00Z"
    assert "do-not-store-me" not in norm["description"]

    # Persisted output verified
    persisted = client.get(f"/api/agents/executions/{body['execution_id']}", headers=admin_headers)
    assert persisted.status_code == 200
    assert persisted.json()["output_data"]["result"]["normalized_incident"]["incident_id"] == "INC-2041"

    # Existing incident completely unchanged
    after = client.get("/api/incidents/INC-2041", headers=admin_headers).json()
    assert after["status"] == before["status"]
    assert after["severity"] == before["severity"]
    assert after["service"] == before["service"]
    assert after["title"] == before["title"]
    assert after["summary_text"] == before["summary_text"]

    # Unsupported source rejected cleanly
    bad_src = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={"incident_id": "INC-2041", "source": "unknown_source", "payload": {}},
    )
    assert bad_src.status_code == 422
