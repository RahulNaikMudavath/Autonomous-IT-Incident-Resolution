"""Integration, persistence, concurrency, migration v7, backfill & security tests for Step 1.5."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import pytest

from agents.repositories.fingerprint_repository import IncidentFingerprintRepository
from agents.triage.deduplication.backfill import backfill_fingerprints
from agents.triage.deduplication.evaluator import evaluate_dataset
from backend.app.db.migrations import rollback_incident_fingerprints_migration, run_all_migrations

ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_step_1_5.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-step15-min-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_CLASSIFICATION_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_ASSESSMENT_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_ENABLED", "true")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-step15-min-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
    settings.alertmanager_webhook_secret = "test-webhook-secret-aegisops"
    settings.webhook_secret = "test-webhook-secret-aegisops"
    settings.agents_enabled = True
    settings.triage_agent_enabled = True
    settings.triage_classification_enabled = True
    settings.triage_assessment_enabled = True
    settings.triage_deduplication_enabled = True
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


def test_migration_v7_idempotent_and_rollback_compatible(tmp_path: Path):
    db_file = tmp_path / "mig_v7.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        run_all_migrations(conn)
        run_all_migrations(conn)
        versions = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 7 in versions
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "incident_fingerprints" in tables

        rollback_incident_fingerprints_migration(conn)
        conn.commit()
        tables_after = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "incident_fingerprints" not in tables_after
    finally:
        conn.close()


def test_api_deduplication_self_exclusion_persistence_rbac_and_disabled(client: TestClient):
    from backend.app.config import settings

    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    operator_headers = _login(client, OPERATOR_EMAIL, OPERATOR_PW)
    viewer_headers = _login(client, VIEWER_EMAIL, VIEWER_PW)

    # RBAC checks
    assert client.post("/api/agents/triage_correlation/execute", json={"incident_id": "INC-2039", "source": "database", "payload": {}}).status_code == 401
    assert client.post("/api/agents/triage_correlation/execute", headers=viewer_headers, json={"incident_id": "INC-2039", "source": "database", "payload": {}}).status_code == 403

    before = client.get("/api/incidents/INC-2039", headers=admin_headers).json()

    # Re-executing twice for INC-2039 must never match INC-2039 against itself!
    for _ in range(2):
        res = client.post(
            "/api/agents/triage_correlation/execute",
            headers=operator_headers,
            json={"schema_version": "1.0", "incident_id": "INC-2039", "source": "database", "payload": {}},
        )
        assert res.status_code == 200, res.text
        result = res.json()["output"]["result"]
        dedup = result["deduplication"]
        assert dedup["schema_version"] == "1.0"
        assert dedup["fingerprint_version"] == "1.0.0"
        assert dedup["canonical_incident_id"] != "INC-2039"
        assert dedup["matched_incident_id"] != "INC-2039"
        assert result["correlated_incident_ids"] == []

    # Original DB record untouched
    after = client.get("/api/incidents/INC-2039", headers=admin_headers).json()
    assert after["status"] == before["status"]
    assert after["severity"] == before["severity"]
    assert after["title"] == before["title"]

    # Fingerprints persisted without duplicates
    repo = IncidentFingerprintRepository()
    fps = repo.get_fingerprints_for_incident("INC-2039")
    assert len(fps) >= 1
    assert len(fps) == len({(r["fingerprint_type"], r["fingerprint_version"]) for r in fps})

    # Disabled deduplication writes NO fingerprints
    settings.triage_deduplication_enabled = False
    dis = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={"schema_version": "1.0", "incident_id": "INC-2040", "source": "database", "payload": {}},
    )
    assert dis.status_code == 200, dis.text
    dis_result = dis.json()["output"]["result"]
    assert dis_result["deduplication"]["decision"] == "DISABLED"
    assert dis_result["classification"]["classification_status"] == "CLASSIFIED"
    assert repo.get_fingerprints_for_incident("INC-2040") == []


def test_backfill_dry_run_idempotency_and_concurrent_upserts(client: TestClient):
    dry = backfill_fingerprints(dry_run=True, batch_size=5)
    assert dry["dry_run"] is True
    assert dry["incidents_processed"] >= 12
    assert dry["fingerprints_written"] == 0

    first = backfill_fingerprints(dry_run=False, batch_size=5)
    assert first["failures"] == []
    assert first["fingerprints_written"] > 0

    # Idempotent re-run produces identical distinct fingerprint row count
    repo = IncidentFingerprintRepository()
    cnt_before = repo.count_fingerprints()
    second = backfill_fingerprints(dry_run=False, batch_size=5)
    assert second["failures"] == []
    assert repo.count_fingerprints() == cnt_before

    # Concurrent upserts never create duplicate rows
    sample_row = {
        "incident_id": "INC-2039",
        "authorized_scope_id": "default",
        "fingerprint_type": "incident_signature",
        "fingerprint_version": "1.0.0",
        "fingerprint_hash": "a" * 64,
        "fingerprint_completeness": 0.9,
        "identity_provenance": "concurrency_test",
    }
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(lambda _i: repo.upsert_fingerprints([sample_row]), range(12)))
    rows = [
        r for r in repo.get_fingerprints_for_incident("INC-2039")
        if r["fingerprint_type"] == "incident_signature"
    ]
    assert len(rows) == 1


def test_api_rejects_client_fingerprint_and_canonical_injection(client: TestClient):
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    res = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={
            "schema_version": "1.0",
            "incident_id": "INC-2039",
            "source": "manual",
            "payload": {
                "title": "High CPU",
                "description": "Attempt injection",
                "canonical_incident_id": "INC-2041",
            },
        },
    )
    assert res.status_code == 400
    assert res.json()["error"]["code"] == "AGENT_INPUT_INVALID"


def test_deduplication_evaluation_datasets():
    fixtures = Path(__file__).resolve().parent / "fixtures"
    dev = evaluate_dataset(fixtures / "deduplication_dev_dataset.json")
    held = evaluate_dataset(fixtures / "deduplication_eval_dataset.json")

    assert dev["fp"] == 0, dev["mismatches"]
    assert dev["fn"] == 0, dev["mismatches"]
    assert held["fp"] == 0, held["mismatches"]
    assert held["fn"] == 0, held["mismatches"]
    assert held["actual_suppression_count"] == 0
    assert held["actual_merge_count"] == 0
