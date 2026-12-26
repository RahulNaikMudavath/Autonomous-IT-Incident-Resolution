from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient

from backend.app.config import settings
from backend.app.services.orchestrator import ConflictError


ADMIN_EMAIL = "apr.admin@aegisops.test"
ADMIN_PW = "Harbor-Quartz-Lantern-Passphrase-2026!"


@pytest.fixture()
def apr_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "concurrent_approvals.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "execution_mode", "DEMO")
    monkeypatch.setattr(settings, "isolated_test_mode", False)
    monkeypatch.setattr(settings, "auth_jwt_secret", "approvals-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "approvals-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)

    from backend.app.api.routes import orchestrator
    from backend.app.db.seed import seed_database
    from backend.app.main import app
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.user_service import user_service

    rate_limiter.clear()
    orchestrator.gemini.configure("")
    seed_database(force=True)
    user_service.create_user(
        full_name="Approval Admin",
        email=ADMIN_EMAIL,
        password=ADMIN_PW,
        role="ADMIN",
        must_change_password=False,
    )

    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PW})
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        yield client, headers, db_file, orchestrator


def _create_pending_approval(db_file: Path, inc_id: str, apr_id: str) -> None:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        conn.execute(
            """
            INSERT INTO incidents (
                id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                opened_at, opened_relative, date_bucket, is_simulated, execution_mode, pipeline_json, evidence_json, validation_json
            ) VALUES (?, 'Disk full', 'prod-db-02', 'prod-db-02', 'High', 'Awaiting Approval', 'Remediation Planner', 'planner-01', '2026-01-01T00:00:00+00:00', 'just now', '24h', 0, 'DEMO', '[]', '{}', '{"checks": []}')
            """,
            (inc_id,),
        )
        conn.execute(
            """
            INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
            VALUES (?, 1, '1. Purge logs', 'High', 'ssh_purge_and_reload', 'Needs human approval', 'Restore archives', 'Needs Approval')
            """,
            (inc_id,),
        )
        conn.execute(
            """
            INSERT INTO approvals (
                id, incident_id, step_order, risk_tier, agent_short, title, rationale,
                expected_impact, rollback_plan, requested_at, requested_rel, status
            ) VALUES (?, ?, 1, 'High', 'planner-01', '1. Purge logs', 'Needs human approval', 'Purge logs', 'Restore archives', '2026-01-01T00:00:00+00:00', 'Just now', 'Pending')
            """,
            (apr_id, inc_id),
        )
        conn.commit()
    finally:
        conn.close()


def _read_state(db_file: Path, inc_id: str, apr_id: str) -> tuple[str, str]:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        apr_status = conn.execute("SELECT status FROM approvals WHERE id = ?", (apr_id,)).fetchone()[0]
        inc_status = conn.execute("SELECT status FROM incidents WHERE id = ?", (inc_id,)).fetchone()[0]
        return apr_status, inc_status
    finally:
        conn.close()


def test_concurrent_approve_calls_execute_once_and_raise_conflict(apr_env, monkeypatch):
    _client, _headers, db_file, orchestrator = apr_env
    _create_pending_approval(db_file, "INC-CONC-1", "APR-CONC-1")

    orig_exec = orchestrator._execute_and_validate_steps
    exec_calls = 0
    exec_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def spy_exec(*args, **kwargs):
        nonlocal exec_calls
        with exec_lock:
            exec_calls += 1
        time.sleep(0.08)
        return orig_exec(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "_execute_and_validate_steps", spy_exec)

    def _call(idx: int):
        barrier.wait(timeout=5.0)
        try:
            return ("ok", orchestrator.decide_approval("APR-CONC-1", action="approve", actor=f"Admin {idx}"))
        except ConflictError as exc:
            return ("conflict", str(exc))

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(_call, range(2)))

    kinds = sorted(o[0] for o in outcomes)
    assert kinds == ["conflict", "ok"]
    assert exec_calls == 1
    apr_status, inc_status = _read_state(db_file, "INC-CONC-1", "APR-CONC-1")
    assert apr_status == "Approved"
    assert inc_status == "Resolved"


def test_concurrent_approve_and_reject_cannot_overwrite_finalized_decision(apr_env, monkeypatch):
    _client, _headers, db_file, orchestrator = apr_env
    _create_pending_approval(db_file, "INC-RACE-AR", "APR-RACE-AR")

    orig_exec = orchestrator._execute_and_validate_steps
    exec_calls = 0
    exec_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def spy_exec(*args, **kwargs):
        nonlocal exec_calls
        with exec_lock:
            exec_calls += 1
        return orig_exec(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "_execute_and_validate_steps", spy_exec)

    def _call(action: str):
        barrier.wait(timeout=5.0)
        try:
            return (action, "ok", orchestrator.decide_approval("APR-RACE-AR", action=action, actor=f"Op-{action}"))
        except ConflictError:
            return (action, "conflict", None)

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(_call, ["approve", "reject"]))

    winners = [o for o in outcomes if o[1] == "ok"]
    conflicts = [o for o in outcomes if o[1] == "conflict"]
    assert len(winners) == 1
    assert len(conflicts) == 1

    apr_status, inc_status = _read_state(db_file, "INC-RACE-AR", "APR-RACE-AR")
    if winners[0][0] == "approve":
        assert exec_calls == 1
        assert apr_status == "Approved"
        assert inc_status == "Resolved"
    else:
        assert exec_calls == 0
        assert apr_status == "Rejected"
        assert inc_status == "Escalated"


def test_concurrent_api_approval_returns_200_and_409_not_500(apr_env, monkeypatch):
    client, headers, db_file, orchestrator = apr_env
    _create_pending_approval(db_file, "INC-API-CONC", "APR-API-CONC")

    orig_exec = orchestrator._execute_and_validate_steps
    exec_calls = 0
    exec_lock = threading.Lock()
    barrier = threading.Barrier(2)

    def spy_exec(*args, **kwargs):
        nonlocal exec_calls
        with exec_lock:
            exec_calls += 1
        time.sleep(0.08)
        return orig_exec(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "_execute_and_validate_steps", spy_exec)

    def _post(_idx: int):
        barrier.wait(timeout=5.0)
        return client.post(
            "/api/approvals/APR-API-CONC/decide",
            headers=headers,
            json={"action": "approve", "note": "Concurrent API check"},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1, r2 = list(pool.map(_post, range(2)))

    assert sorted([r1.status_code, r2.status_code]) == [200, 409]
    assert exec_calls == 1
    apr_status, inc_status = _read_state(db_file, "INC-API-CONC", "APR-API-CONC")
    assert apr_status == "Approved"
    assert inc_status == "Resolved"


def test_approval_after_request_evidence_succeeds_and_second_conflicts(apr_env):
    client, headers, db_file, _orchestrator = apr_env
    _create_pending_approval(db_file, "INC-EVID-1", "APR-EVID-1")

    ev_res = client.post(
        "/api/approvals/APR-EVID-1/decide",
        headers=headers,
        json={"action": "request_evidence", "note": "Need disk stats"},
    )
    assert ev_res.status_code == 200
    assert _read_state(db_file, "INC-EVID-1", "APR-EVID-1") == ("Evidence Requested", "Awaiting Approval")

    ap_res = client.post(
        "/api/approvals/APR-EVID-1/decide",
        headers=headers,
        json={"action": "approve", "note": "Evidence confirmed"},
    )
    assert ap_res.status_code == 200
    assert ap_res.json()["incident_status"] == "Resolved"

    dup_res = client.post(
        "/api/approvals/APR-EVID-1/decide",
        headers=headers,
        json={"action": "reject", "note": "Too late"},
    )
    assert dup_res.status_code == 409
    assert _read_state(db_file, "INC-EVID-1", "APR-EVID-1") == ("Approved", "Resolved")


def test_unrelated_database_error_is_not_converted_to_conflict(apr_env, monkeypatch):
    _client, _headers, db_file, orchestrator = apr_env
    _create_pending_approval(db_file, "INC-DBERR-1", "APR-DBERR-1")

    import backend.app.services.orchestrator as orch_mod
    from contextlib import contextmanager

    @contextmanager
    def failing_immediate_tx(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")
        yield  # pragma: no cover

    monkeypatch.setattr(orch_mod, "immediate_tx", failing_immediate_tx)
    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        orchestrator.decide_approval("APR-DBERR-1", action="approve", actor="Admin")
