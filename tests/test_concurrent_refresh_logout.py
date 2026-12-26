from pathlib import Path
import sqlite3
import threading
import time

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest


STRONG_ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
JWT_SECRET = "concurrent-refresh-logout-jwt-secret-with-at-least-32-bytes"
WEBHOOK_SECRET = "concurrent-refresh-logout-webhook-secret"


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "refresh_logout.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("AUTH_JWT_SECRET", JWT_SECRET)
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", WEBHOOK_SECRET)

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.email_service import email_service

    settings.database_path = str(db_file)
    settings.auth_jwt_secret = JWT_SECRET
    settings.auth_secret = JWT_SECRET
    settings.auth_jwt_algorithm = "HS256"
    settings.auth_jwt_issuer = "aegisops"
    settings.auth_jwt_audience = "aegisops-console"
    settings.auth_access_token_minutes = 15
    settings.auth_refresh_token_days = 7
    settings.auth_password_reset_minutes = 15
    settings.auth_max_failed_attempts = 5
    settings.auth_lockout_minutes = 15
    settings.argon2_time_cost = 1
    settings.argon2_memory_cost = 8192
    settings.argon2_parallelism = 1
    settings.smtp_host = ""
    settings.smtp_from_email = ""
    email_service.set_test_adapter(None)
    rate_limiter.clear()

    from backend.app.db.seed import seed_database

    seed_database(force=True)
    return db_file


def _provision_admin() -> dict:
    from backend.app.services.user_service import user_service

    return user_service.create_user(
        full_name="Logout Race Admin",
        email="logout.race@company.com",
        password=STRONG_ADMIN_PW,
        role="ADMIN",
        is_active=True,
        must_change_password=False,
        created_by="pytest",
    )


def _get_session_row(db_file: Path, session_id: str) -> sqlite3.Row | None:
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            "SELECT id, user_id, refresh_token_hash, revoked_at, revoke_reason FROM auth_sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
    finally:
        conn.close()


def _login_session(app, email: str, password: str) -> dict:
    with TestClient(app) as client:
        res = client.post("/api/auth/login", json={"email": email, "password": password})
        assert res.status_code == 200
        return {
            "access_token": res.json()["access_token"],
            "refresh_token": res.cookies.get("aegis_refresh_token"),
            "csrf_token": res.cookies.get("aegis_csrf_token"),
            "user_id": res.json()["user"]["id"],
        }


def _logout_with_cookie(app, refresh_token: str, csrf_token: str):
    with TestClient(app) as client:
        client.cookies.set("aegis_refresh_token", refresh_token)
        client.cookies.set("aegis_csrf_token", csrf_token)
        return client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})


def _refresh_with_cookie(app, refresh_token: str, csrf_token: str):
    with TestClient(app) as client:
        client.cookies.set("aegis_refresh_token", refresh_token)
        client.cookies.set("aegis_csrf_token", csrf_token)
        return client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_token})


def test_normal_logout_with_current_refresh_token(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        sess = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(s0["refresh_token"]),),
        ).fetchone()
        assert sess is not None
        session_id = sess["id"]
    finally:
        conn.close()

    resp = _logout_with_cookie(app, s0["refresh_token"], s0["csrf_token"])
    assert resp.status_code == 200
    assert resp.json() == {"ok": True}
    set_cookies = " ".join(resp.headers.get_list("set-cookie")).lower()
    assert "aegis_refresh_token=" in set_cookies
    assert "max-age=0" in set_cookies or 'aegis_refresh_token=""' in set_cookies

    row = _get_session_row(isolated_env, session_id)
    assert row is not None
    assert row["revoked_at"] is not None
    assert row["revoke_reason"] == "logout"

    assert _refresh_with_cookie(app, s0["refresh_token"], s0["csrf_token"]).status_code == 401
    with TestClient(app) as client:
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {s0['access_token']}"})
        assert me.status_code == 401


def test_stale_t0_logout_revokes_rotated_session_t1_and_access_token(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    t0 = s0["refresh_token"]
    csrf_0 = s0["csrf_token"]

    # Rotate T0 -> T1
    r1 = _refresh_with_cookie(app, t0, csrf_0)
    assert r1.status_code == 200
    t1 = r1.cookies.get("aegis_refresh_token")
    csrf_1 = r1.cookies.get("aegis_csrf_token")
    access_1 = r1.json()["access_token"]
    assert t1 and t1 != t0

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        sess = conn.execute(
            "SELECT id, refresh_token_hash FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t1),),
        ).fetchone()
        assert sess is not None
        session_id = sess["id"]
    finally:
        conn.close()

    # Logout using stale T0 (cookie-only, no Authorization header)
    logout_resp = _logout_with_cookie(app, t0, csrf_0)
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"ok": True}

    row = _get_session_row(isolated_env, session_id)
    assert row is not None
    assert row["revoked_at"] is not None
    assert row["revoke_reason"] == "logout"
    assert row["refresh_token_hash"] == sha256_token(t1)

    # Replacement refresh token T1 cannot refresh after logout
    assert _refresh_with_cookie(app, t1, csrf_1).status_code == 401

    # Access token issued alongside T1 cannot access protected endpoints
    with TestClient(app) as client:
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_1}"})
        assert me.status_code == 401


def test_concurrent_refresh_commits_first_then_stale_logout_revokes(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import SessionService, sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    t0 = s0["refresh_token"]
    csrf_0 = s0["csrf_token"]

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        session_id = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t0),),
        ).fetchone()["id"]
    finally:
        conn.close()

    # Independent SessionService simulates another worker process without shared _tx_lock.
    refresh_svc = SessionService()
    refresh_done = threading.Event()
    results: dict[str, object] = {}

    def _run_refresh() -> None:
        try:
            res = refresh_svc.rotate_refresh_token(
                raw_refresh_token=t0,
                ip_address="127.0.0.1",
                user_agent="worker-refresh",
            )
            results["refresh_ok"] = res
        except Exception as exc:
            results["refresh_err"] = exc
        finally:
            refresh_done.set()

    def _run_logout() -> None:
        assert refresh_done.wait(timeout=5.0)
        results["logout_resp"] = _logout_with_cookie(app, t0, csrf_0)

    t_refresh = threading.Thread(target=_run_refresh)
    t_logout = threading.Thread(target=_run_logout)
    t_refresh.start()
    t_logout.start()
    t_refresh.join(timeout=10.0)
    t_logout.join(timeout=10.0)

    assert "refresh_ok" in results, f"Expected refresh to commit first, got: {results}"
    refreshed = results["refresh_ok"]
    logout_resp = results["logout_resp"]
    assert logout_resp.status_code == 200
    assert logout_resp.json() == {"ok": True}

    t1 = refreshed["raw_refresh_token"]
    access_1 = refreshed["access_token"]

    row = _get_session_row(isolated_env, session_id)
    assert row is not None
    assert row["revoked_at"] is not None
    assert row["revoke_reason"] == "logout"

    assert _refresh_with_cookie(app, t1, csrf_0).status_code == 401
    with TestClient(app) as client:
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_1}"})
        assert me.status_code == 401


def test_concurrent_logout_commits_first_and_refresh_cannot_resurrect_session(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import SessionService, sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    t0 = s0["refresh_token"]
    csrf_0 = s0["csrf_token"]

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        session_id = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t0),),
        ).fetchone()["id"]
    finally:
        conn.close()

    refresh_svc = SessionService()
    logout_done = threading.Event()
    results: dict[str, object] = {}

    def _run_logout() -> None:
        try:
            results["logout_resp"] = _logout_with_cookie(app, t0, csrf_0)
        finally:
            logout_done.set()

    def _run_refresh() -> None:
        assert logout_done.wait(timeout=5.0)
        try:
            results["refresh_ok"] = refresh_svc.rotate_refresh_token(
                raw_refresh_token=t0,
                ip_address="127.0.0.1",
                user_agent="worker-refresh",
            )
        except HTTPException as exc:
            results["refresh_exc"] = exc

    t_logout = threading.Thread(target=_run_logout)
    t_refresh = threading.Thread(target=_run_refresh)
    t_logout.start()
    t_refresh.start()
    t_logout.join(timeout=10.0)
    t_refresh.join(timeout=10.0)

    logout_resp = results["logout_resp"]
    assert logout_resp.status_code == 200
    assert "refresh_ok" not in results, "Refresh must not succeed after logout commits first"
    refresh_exc = results["refresh_exc"]
    assert isinstance(refresh_exc, HTTPException)
    assert refresh_exc.status_code == 401

    row = _get_session_row(isolated_env, session_id)
    assert row is not None
    assert row["revoked_at"] is not None
    assert row["revoke_reason"] == "logout"
    assert row["refresh_token_hash"] == sha256_token(t0)

    with TestClient(app) as client:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {s0['access_token']}"}).status_code == 401


def test_repeated_logout_with_stale_token_is_idempotent(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    t0 = s0["refresh_token"]
    csrf_0 = s0["csrf_token"]

    r1 = _refresh_with_cookie(app, t0, csrf_0)
    assert r1.status_code == 200
    t1 = r1.cookies.get("aegis_refresh_token")

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        session_id = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t1),),
        ).fetchone()["id"]
    finally:
        conn.close()

    first = _logout_with_cookie(app, t0, csrf_0)
    assert first.status_code == 200
    assert first.json() == {"ok": True}
    row_after_first = _get_session_row(isolated_env, session_id)
    assert row_after_first is not None and row_after_first["revoked_at"] is not None

    time.sleep(0.05)
    second = _logout_with_cookie(app, t0, csrf_0)
    assert second.status_code == 200
    assert second.json() == {"ok": True}
    row_after_second = _get_session_row(isolated_env, session_id)
    assert row_after_second is not None
    assert row_after_second["revoked_at"] == row_after_first["revoked_at"]
    assert row_after_second["revoke_reason"] == "logout"


def test_invalid_or_unknown_token_cannot_revoke_unrelated_session(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    valid = _login_session(app, admin["email"], STRONG_ADMIN_PW)

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        session_id = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(valid["refresh_token"]),),
        ).fetchone()["id"]
    finally:
        conn.close()

    bogus = _logout_with_cookie(app, "nonexistent-refresh-token-value", "bogus-csrf-token")
    assert bogus.status_code == 200
    assert bogus.json() == {"ok": True}

    row = _get_session_row(isolated_env, session_id)
    assert row is not None
    assert row["revoked_at"] is None
    with TestClient(app) as client:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid['access_token']}"}).status_code == 200


def test_stale_logout_does_not_revoke_other_independent_session_of_same_user(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    session_a = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    session_b = _login_session(app, admin["email"], STRONG_ADMIN_PW)

    r_a1 = _refresh_with_cookie(app, session_a["refresh_token"], session_a["csrf_token"])
    assert r_a1.status_code == 200
    t_a1 = r_a1.cookies.get("aegis_refresh_token")
    csrf_a1 = r_a1.cookies.get("aegis_csrf_token")
    access_a1 = r_a1.json()["access_token"]

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        sid_a = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t_a1),),
        ).fetchone()["id"]
        sid_b = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(session_b["refresh_token"]),),
        ).fetchone()["id"]
    finally:
        conn.close()
    assert sid_a != sid_b

    # Logout session A using stale T0_A
    logout_a = _logout_with_cookie(app, session_a["refresh_token"], session_a["csrf_token"])
    assert logout_a.status_code == 200

    # Session A is revoked (both T1_A and access_A1 rejected)
    assert _get_session_row(isolated_env, sid_a)["revoked_at"] is not None
    assert _refresh_with_cookie(app, t_a1, csrf_a1).status_code == 401
    with TestClient(app) as client:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_a1}"}).status_code == 401

    # Session B remains active and usable
    assert _get_session_row(isolated_env, sid_b)["revoked_at"] is None
    with TestClient(app) as client:
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {session_b['access_token']}"}).status_code == 200
    assert _refresh_with_cookie(app, session_b["refresh_token"], session_b["csrf_token"]).status_code == 200


def test_db_revocation_failure_does_not_return_successful_logout(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    s0 = _login_session(app, admin["email"], STRONG_ADMIN_PW)
    t0 = s0["refresh_token"]
    csrf_0 = s0["csrf_token"]

    r1 = _refresh_with_cookie(app, t0, csrf_0)
    assert r1.status_code == 200
    t1 = r1.cookies.get("aegis_refresh_token")

    # Inject a real SQLite write failure on session revocation updates.
    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        session_id = conn.execute(
            "SELECT id FROM auth_sessions WHERE refresh_token_hash = ?",
            (sha256_token(t1),),
        ).fetchone()["id"]
        conn.execute(
            """
            CREATE TRIGGER fail_auth_session_revoke
            BEFORE UPDATE ON auth_sessions
            BEGIN
                SELECT RAISE(ABORT, 'injected revocation failure');
            END;
            """
        )
        conn.commit()
    finally:
        conn.close()

    with TestClient(app, raise_server_exceptions=False) as client:
        client.cookies.set("aegis_refresh_token", t0)
        client.cookies.set("aegis_csrf_token", csrf_0)
        failed = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_0})
        assert failed.status_code == 500

    # Session remains unrevoked after rolled-back failure
    assert _get_session_row(isolated_env, session_id)["revoked_at"] is None

    # Remove trigger and verify retry succeeds
    conn = sqlite3.connect(str(isolated_env))
    try:
        conn.execute("DROP TRIGGER fail_auth_session_revoke;")
        conn.commit()
    finally:
        conn.close()

    retry = _logout_with_cookie(app, t0, csrf_0)
    assert retry.status_code == 200
    assert retry.json() == {"ok": True}
    assert _get_session_row(isolated_env, session_id)["revoked_at"] is not None
