"""Security & scope-isolation tests for Step 1.6 Incident Correlation."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from agents.triage.correlation.engine import CorrelationEngine
from agents.triage.correlation.schemas import DependencyEdge
from agents.triage.deduplication.enums import IdentityVerificationStatus
from agents.triage.normalizer import finalize_normalized_incident

ADMIN_EMAIL = "admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
VIEWER_EMAIL = "viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


def test_scenario_o_unauthorized_scope_excluded_without_leakage():
    now = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
    now_iso = now.isoformat().replace("+00:00", "Z")
    engine = CorrelationEngine()
    norm = finalize_normalized_incident(
        incident_id="INC-TENANT-A-1",
        source="database",
        title="Database pool exhaustion",
        description="No more connections allowed",
        service="orders-db",
        environment="prod",
        reported_severity="Critical",
        status="Investigating",
        occurred_at=now_iso,
        labels={"environment": "prod"},
    )
    unauth_cand = {
        "id": "INC-SECRET-TENANT-B",
        "title": "Order service timeout",
        "summary_text": "Timeout reaching orders-db",
        "service": "order-service",
        "environment": "prod",
        "severity": "High",
        "status": "Investigating",
        "opened_at": (now + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"),
        "scope_id": "tenant-b",
        "evidence_json": '{"labels":{"environment":"prod"}}',
    }
    res = engine.correlate(
        norm,
        authorized_scope_id="tenant-a",
        assessed_at=now + timedelta(minutes=5),
        _candidate_rows_override=[unauth_cand],
        _dependency_edges_override=[
            DependencyEdge(
                source_service_id="order-service",
                target_service_id="orders-db",
                scope_id="tenant-a",
                verification_status=IdentityVerificationStatus.VERIFIED,
                reliability=1.0,
            )
        ],
        _topology_links_override=[],
    )
    blob = str(res.model_dump())
    assert "INC-SECRET-TENANT-B" not in blob
    assert res.related_incident_ids == []
    assert res.rejected_candidates == []


def test_api_rejects_client_injected_correlation_policy_or_edges(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_corr_sec.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-corr-sec-32-bytes")

    from backend.app.config import settings
    from backend.app.db.seed import seed_database
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.user_service import user_service

    settings.database_path = str(db_file)
    settings.auth_jwt_secret = "test-jwt-secret-aegisops-corr-sec-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
    settings.argon2_time_cost = 1
    settings.argon2_memory_cost = 8192
    settings.argon2_parallelism = 1
    rate_limiter.clear()
    seed_database(force=True)
    user_service.create_user(full_name="Admin", email=ADMIN_EMAIL, password=ADMIN_PW, role="ADMIN", is_active=True, must_change_password=False, created_by="test")
    user_service.create_user(full_name="Viewer", email=VIEWER_EMAIL, password=VIEWER_PW, role="VIEWER", is_active=True, must_change_password=False, created_by="test")

    from backend.app.main import app

    with TestClient(app) as client:
        assert client.post("/api/agents/triage_correlation/execute", json={"incident_id": "INC-2041", "source": "database", "payload": {}}).status_code == 401
        v_tok = client.post("/api/auth/login", json={"email": VIEWER_EMAIL, "password": VIEWER_PW}).json()["access_token"]
        assert client.post(
            "/api/agents/triage_correlation/execute",
            headers={"Authorization": f"Bearer {v_tok}"},
            json={"incident_id": "INC-2041", "source": "database", "payload": {}},
        ).status_code == 403

        a_tok = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PW}).json()["access_token"]
        for forbidden_key in ("correlation_policy", "dependency_edges", "root_cause_candidates", "correlation_score"):
            resp = client.post(
                "/api/agents/triage_correlation/execute",
                headers={"Authorization": f"Bearer {a_tok}"},
                json={"incident_id": "INC-2041", "source": "database", "payload": {}, forbidden_key: "injected"},
            )
            assert resp.status_code == 422, (forbidden_key, resp.status_code)
