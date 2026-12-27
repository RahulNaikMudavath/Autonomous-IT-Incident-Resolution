"""Integration tests for Step 1.6 DB repositories, migration v8, evaluator & Agent API."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import pytest

from agents.repositories.dependency_repository import ServiceDependencyRepository
from agents.repositories.topology_repository import InfrastructureTopologyRepository
from agents.triage.correlation.evaluator import evaluate_dataset
from backend.app.db.migrations import rollback_correlation_topology_migration, run_all_migrations

ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_step_1_6.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-step16-min-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_CLASSIFICATION_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_ASSESSMENT_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_DEDUPLICATION_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_CORRELATION_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_CORRELATION_POLICY_VERSION", "1.1.0")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-step16-min-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
    settings.alertmanager_webhook_secret = "test-webhook-secret-aegisops"
    settings.webhook_secret = "test-webhook-secret-aegisops"
    settings.agents_enabled = True
    settings.triage_agent_enabled = True
    settings.triage_classification_enabled = True
    settings.triage_assessment_enabled = True
    settings.triage_deduplication_enabled = True
    settings.triage_correlation_enabled = True
    settings.triage_correlation_policy_version = "1.1.0"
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
            full_name=name, email=email, password=pw, role=role,
            is_active=True, must_change_password=False, created_by="pytest_fixture",
        )

    from backend.app.main import app

    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_migration_v8_idempotent_and_rollback_compatible(tmp_path: Path):
    db_file = tmp_path / "mig_v8.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        run_all_migrations(conn)
        run_all_migrations(conn)
        versions = {r["version"] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
        assert 8 in versions
        tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "service_dependencies" in tables
        assert "infrastructure_relationships" in tables

        rollback_correlation_topology_migration(conn)
        conn.commit()
        tables_after = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "service_dependencies" not in tables_after
        assert "infrastructure_relationships" not in tables_after

        run_all_migrations(conn)
        tables_re = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "service_dependencies" in tables_re
    finally:
        conn.close()


def test_api_correlation_end_to_end_repo_retrieval_concurrency_and_disabled(client: TestClient):
    from backend.app.config import settings
    from backend.app.db.database import db_session

    # Populate verified dependency & topology links using real repositories
    dep_repo = ServiceDependencyRepository()
    dep_repo.upsert_dependencies([
        {
            "scope_id": "default",
            "source_service_id": "payments-api",
            "target_service_id": "prod-db-02",
            "dependency_type": "database",
            "criticality": "critical",
            "verification_status": "VERIFIED",
            "reliability": 1.0,
            "evidence_source": "service_catalog",
            "last_verified_at": "2026-12-26T00:00:00Z",
        }
    ])
    topo_repo = InfrastructureTopologyRepository()
    topo_repo.upsert_relationships([
        {
            "scope_id": "default",
            "source_resource_id": "payments-api",
            "target_resource_id": "prod-db-02",
            "relationship_type": "uses_database",
            "verification_status": "VERIFIED",
            "reliability": 1.0,
            "evidence_source": "cmdb",
            "last_verified_at": "2026-12-26T00:00:00Z",
        }
    ])

    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    before = client.get("/api/incidents/INC-2041", headers=admin_headers).json()

    # Concurrent execution against real DB candidate retrieval
    def _exec(idx: int):
        return client.post(
            "/api/agents/triage_correlation/execute",
            headers={**admin_headers, "Idempotency-Key": f"corr-conc-{idx}"},
            json={"schema_version": "1.0", "incident_id": "INC-2041", "source": "database", "payload": {}},
        )

    with ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(pool.map(_exec, range(3)))

    assert all(r.status_code == 200 for r in responses)
    data = responses[0].json()
    assert data["status"] == "SUCCEEDED"
    result = data["output"]["result"]
    corr = result["correlation"]
    assert corr["schema_version"] == "1.0"
    assert corr["policy_version"] == "1.1.0"
    assert "INC-2041" not in corr["related_incident_ids"]
    # Real dependency retrieval should discover INC-2040 (payments-api)
    assert any(r["incident_id"] == "INC-2040" for r in corr["relationships"])
    # Existing incident record completely unchanged
    after = client.get("/api/incidents/INC-2041", headers=admin_headers).json()
    assert after["status"] == before["status"]
    assert after["severity"] == before["severity"]
    assert after["title"] == before["title"]

    # Disabled correlation preserves earlier stages
    settings.triage_correlation_enabled = False
    dis = client.post(
        "/api/agents/triage_correlation/execute",
        headers=admin_headers,
        json={"incident_id": "INC-2041", "source": "database", "payload": {}},
    )
    assert dis.status_code == 200
    dis_res = dis.json()["output"]["result"]
    assert dis_res["correlation"]["decision"] == "DISABLED"
    assert dis_res["classification"]["category"] == "STORAGE"
    settings.triage_correlation_enabled = True
    settings.triage_correlation_policy_version = "1.1.0"


def test_correlation_evaluation_datasets_and_safety():
    topo_path = FIXTURES / "correlation_topology_fixtures.json"
    dev_report = evaluate_dataset(FIXTURES / "correlation_dev_dataset.json", topo_path)
    eval_report = evaluate_dataset(FIXTURES / "correlation_eval_dataset.json", topo_path)

    assert dev_report["total_cases"] == 52
    assert eval_report["total_cases"] == 52
    assert dev_report["safety_measured"]["self_relationships"] == 0
    assert dev_report["safety_measured"]["unauthorized_relationships"] == 0
    assert eval_report["safety_measured"]["self_relationships"] == 0
    assert eval_report["safety_measured"]["unauthorized_relationships"] == 0
    assert eval_report["false_positive_rate"] <= 0.05
    assert eval_report["conditional_precision"] >= 0.95
