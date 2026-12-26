from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient

from backend.app.config import settings


ADMIN_EMAIL = "atom.admin@aegisops.test"
ADMIN_PW = "Harbor-Quartz-Lantern-Passphrase-2026!"
USER_EMAIL = "atom.user@aegisops.test"
USER_PW = "Cedar-Compass-River-Passphrase-2026!"
NEW_PW = "Summit-Glacier-Atlas-Passphrase-2026!"
TEMP_PW = "Cobalt-Timber-Signal-Passphrase-2026!"


@pytest.fixture()
def atom_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "cred_atomicity.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "execution_mode", "DEMO")
    monkeypatch.setattr(settings, "auth_jwt_secret", "atomicity-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "atomicity-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "auth_cookie_secure", False)
    monkeypatch.setattr(settings, "auth_max_failed_attempts", 5)
    monkeypatch.setattr(settings, "auth_lockout_minutes", 15)
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)

    from backend.app.db.seed import seed_database
    from backend.app.main import app
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.email_service import email_service
    from backend.app.services.user_service import user_service

    email_service.set_test_adapter(None)
    rate_limiter.clear()
    seed_database(force=True)

    admin = user_service.create_user(
        full_name="Atomicity Admin",
        email=ADMIN_EMAIL,
        password=ADMIN_PW,
        role="ADMIN",
        must_change_password=False,
    )
    user = user_service.create_user(
        full_name="Atomicity User",
        email=USER_EMAIL,
        password=USER_PW,
        role="OPERATOR",
        must_change_password=False,
    )
    yield app, db_file, admin, user


def _login_session(app, email: str, password: str) -> dict:
    client = TestClient(app)
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    data = res.json()
    return {
        "client": client,
        "access_token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
        "refresh_token": res.cookies.get("aegis_refresh_token"),
        "csrf_token": res.cookies.get("aegis_csrf_token"),
    }


def _refresh(sess: dict):
    return sess["client"].post(
        "/api/auth/refresh",
        headers={"X-CSRF-Token": sess["csrf_token"] or ""},
    )


def _refresh_raw(app, refresh_token: str, csrf_token: str):
    """Replay explicit raw refresh/CSRF cookies on a fresh client so cleared cookie jars cannot mask results."""
    client = TestClient(app)
    client.cookies.set("aegis_refresh_token", refresh_token, path="/api/auth")
    client.cookies.set("aegis_csrf_token", csrf_token, path="/")
    return client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_token})


def _db_user(db_file: Path, user_id: str) -> sqlite3.Row:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    finally:
        conn.close()


def _db_sessions(db_file: Path, user_id: str) -> list[sqlite3.Row]:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute("SELECT * FROM auth_sessions WHERE user_id = ?", (user_id,)).fetchall()
    finally:
        conn.close()


def test_a_normal_password_change_keeps_current_and_revokes_other_session(atom_env):
    app, db_file, _admin, user = atom_env
    sess_a = _login_session(app, USER_EMAIL, USER_PW)
    sess_b = _login_session(app, USER_EMAIL, USER_PW)

    res = sess_a["client"].post(
        "/api/auth/change-password",
        headers=sess_a["headers"],
        json={"current_password": USER_PW, "new_password": NEW_PW},
    )
    assert res.status_code == 200, res.text

    # Session A stays authenticated.
    assert sess_a["client"].get("/api/auth/me", headers=sess_a["headers"]).status_code == 200
    # Session B's old access and refresh tokens are both rejected.
    assert sess_b["client"].get("/api/auth/me", headers=sess_b["headers"]).status_code == 401
    assert _refresh(sess_b).status_code == 401

    sessions = _db_sessions(db_file, user["id"])
    active = [s for s in sessions if s["revoked_at"] is None]
    revoked = [s for s in sessions if s["revoked_at"] is not None]
    assert len(active) == 1
    assert len(revoked) == 1
    assert revoked[0]["revoke_reason"] == "password_changed"


def test_b_password_change_revocation_failure_rolls_back_atomically(atom_env, monkeypatch):
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service
    from backend.app.services.session_service import session_service

    app, db_file, _admin, user = atom_env
    sess_a = _login_session(app, USER_EMAIL, USER_PW)
    sess_b = _login_session(app, USER_EMAIL, USER_PW)

    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        sess_a["client"].post("/api/auth/forgot-password", json={"email": USER_EMAIL})
    finally:
        email_service.set_test_adapter(None)

    hash_before = _db_user(db_file, user["id"])["password_hash"]
    orig_revoke = session_service.revoke_all_user_sessions_in_tx

    def boom_revoke(*args, **kwargs):
        raise sqlite3.OperationalError("simulated session revocation failure")

    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", boom_revoke)
    with TestClient(app, raise_server_exceptions=False) as nr_client:
        res = nr_client.post(
            "/api/auth/change-password",
            headers=sess_a["headers"],
            json={"current_password": USER_PW, "new_password": NEW_PW},
        )
    assert res.status_code == 500

    # Password hash, sessions, and reset token must all be rolled back cleanly.
    assert _db_user(db_file, user["id"])["password_hash"] == hash_before
    assert all(s["revoked_at"] is None for s in _db_sessions(db_file, user["id"]))
    conn = sqlite3.connect(str(db_file))
    try:
        unused = conn.execute(
            "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL",
            (user["id"],),
        ).fetchone()[0]
    finally:
        conn.close()
    assert unused == 1

    # Both existing sessions remain valid before retry, and retry succeeds cleanly once DB recovers.
    assert sess_b["client"].get("/api/auth/me", headers=sess_b["headers"]).status_code == 200
    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", orig_revoke)
    retry = sess_a["client"].post(
        "/api/auth/change-password",
        headers=sess_a["headers"],
        json={"current_password": USER_PW, "new_password": NEW_PW},
    )
    assert retry.status_code == 200
    assert sess_a["client"].get("/api/auth/me", headers=sess_a["headers"]).status_code == 200
    assert sess_b["client"].get("/api/auth/me", headers=sess_b["headers"]).status_code == 401
    assert _refresh(sess_b).status_code == 401


def test_c_password_reset_revokes_all_sessions_and_is_single_use(atom_env):
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service

    app, db_file, _admin, user = atom_env
    sess_1 = _login_session(app, USER_EMAIL, USER_PW)
    sess_2 = _login_session(app, USER_EMAIL, USER_PW)

    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        req = sess_1["client"].post("/api/auth/forgot-password", json={"email": USER_EMAIL})
        assert req.status_code == 200
        raw_tok = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
    finally:
        email_service.set_test_adapter(None)

    reset_res = TestClient(app).post(
        "/api/auth/reset-password",
        json={"token": raw_tok, "new_password": NEW_PW},
    )
    assert reset_res.status_code == 200

    for sess in (sess_1, sess_2):
        assert sess["client"].get("/api/auth/me", headers=sess["headers"]).status_code == 401
        assert _refresh(sess).status_code == 401

    assert all(s["revoked_at"] is not None for s in _db_sessions(db_file, user["id"]))
    replay = TestClient(app).post(
        "/api/auth/reset-password",
        json={"token": raw_tok, "new_password": TEMP_PW},
    )
    assert replay.status_code == 400


def test_d_password_reset_revocation_failure_keeps_token_and_password_retryable(atom_env, monkeypatch):
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service
    from backend.app.services.session_service import session_service

    app, db_file, _admin, user = atom_env
    sess = _login_session(app, USER_EMAIL, USER_PW)
    hash_before = _db_user(db_file, user["id"])["password_hash"]

    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        sess["client"].post("/api/auth/forgot-password", json={"email": USER_EMAIL})
        raw_tok = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
    finally:
        email_service.set_test_adapter(None)

    orig_revoke = session_service.revoke_all_user_sessions_in_tx

    def boom_revoke(*args, **kwargs):
        raise sqlite3.OperationalError("simulated reset revocation failure")

    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", boom_revoke)
    with TestClient(app, raise_server_exceptions=False) as nr_client:
        res = nr_client.post(
            "/api/auth/reset-password",
            json={"token": raw_tok, "new_password": NEW_PW},
        )
    assert res.status_code == 500

    # Password and reset token must remain intact and retryable.
    assert _db_user(db_file, user["id"])["password_hash"] == hash_before
    conn = sqlite3.connect(str(db_file))
    try:
        used_at = conn.execute(
            "SELECT used_at FROM password_reset_tokens WHERE user_id = ?",
            (user["id"],),
        ).fetchone()[0]
    finally:
        conn.close()
    assert used_at is None
    assert all(s["revoked_at"] is None for s in _db_sessions(db_file, user["id"]))

    # Retry succeeds and revokes prior session.
    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", orig_revoke)
    ok = TestClient(app).post(
        "/api/auth/reset-password",
        json={"token": raw_tok, "new_password": NEW_PW},
    )
    assert ok.status_code == 200
    assert sess["client"].get("/api/auth/me", headers=sess["headers"]).status_code == 401
    assert _refresh(sess).status_code == 401


def test_e_admin_temporary_password_reset_atomicity_and_forced_change(atom_env, monkeypatch):
    from backend.app.services.session_service import session_service

    app, db_file, _admin, user = atom_env
    admin_sess = _login_session(app, ADMIN_EMAIL, ADMIN_PW)
    user_sess = _login_session(app, USER_EMAIL, USER_PW)
    hash_before = _db_user(db_file, user["id"])["password_hash"]

    orig_revoke = session_service.revoke_all_user_sessions_in_tx

    def boom_revoke(*args, **kwargs):
        raise sqlite3.OperationalError("simulated admin reset revocation failure")

    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", boom_revoke)
    with TestClient(app, raise_server_exceptions=False) as nr_client:
        failed = nr_client.post(
            f"/api/users/{user['id']}/initiate-password-reset",
            headers=admin_sess["headers"],
            json={"temporary_password": TEMP_PW},
        )
    assert failed.status_code == 500
    assert _db_user(db_file, user["id"])["password_hash"] == hash_before
    assert int(_db_user(db_file, user["id"])["must_change_password"]) == 0
    assert all(s["revoked_at"] is None for s in _db_sessions(db_file, user["id"]))

    # Retry succeeds atomically: old tokens rejected, forced password change active.
    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", orig_revoke)
    ok = admin_sess["client"].post(
        f"/api/users/{user['id']}/initiate-password-reset",
        headers=admin_sess["headers"],
        json={"temporary_password": TEMP_PW},
    )
    assert ok.status_code == 200
    assert user_sess["client"].get("/api/auth/me", headers=user_sess["headers"]).status_code == 401
    assert _refresh(user_sess).status_code == 401

    temp_sess = _login_session(app, USER_EMAIL, TEMP_PW)
    assert temp_sess["client"].get("/api/auth/me", headers=temp_sess["headers"]).json()["must_change_password"] is True
    assert temp_sess["client"].get("/api/dashboard", headers=temp_sess["headers"]).status_code == 403


def test_f_deactivation_and_reactivation_keep_prior_tokens_permanently_rejected(atom_env, monkeypatch):
    from backend.app.services.session_service import session_service

    app, db_file, _admin, user = atom_env
    admin_sess = _login_session(app, ADMIN_EMAIL, ADMIN_PW)
    user_sess = _login_session(app, USER_EMAIL, USER_PW)

    orig_revoke = session_service.revoke_all_user_sessions_in_tx

    def boom_revoke(*args, **kwargs):
        raise sqlite3.OperationalError("simulated deactivation revocation failure")

    # Failure during revocation rolls back deactivation cleanly.
    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", boom_revoke)
    with TestClient(app, raise_server_exceptions=False) as nr_client:
        fail_deact = nr_client.post(f"/api/users/{user['id']}/deactivate", headers=admin_sess["headers"])
    assert fail_deact.status_code == 500
    assert int(_db_user(db_file, user["id"])["is_active"]) == 1
    assert all(s["revoked_at"] is None for s in _db_sessions(db_file, user["id"]))

    # Successful deactivation revokes all prior sessions atomically.
    old_access = user_sess["access_token"]
    old_refresh = user_sess["refresh_token"]
    old_csrf = user_sess["csrf_token"]
    assert old_refresh and old_csrf

    monkeypatch.setattr(session_service, "revoke_all_user_sessions_in_tx", orig_revoke)
    deact = admin_sess["client"].post(f"/api/users/{user['id']}/deactivate", headers=admin_sess["headers"])
    assert deact.status_code == 200
    assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    assert TestClient(app).get("/api/dashboard", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    deact_refresh = _refresh_raw(app, old_refresh, old_csrf)
    assert deact_refresh.status_code == 401
    assert "revoked" in deact_refresh.json()["detail"].lower()

    # Reactivating must NOT restore old access or raw refresh tokens (replay on fresh clients).
    react = admin_sess["client"].post(f"/api/users/{user['id']}/activate", headers=admin_sess["headers"])
    assert react.status_code == 200
    assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    assert TestClient(app).get("/api/dashboard", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    react_refresh = _refresh_raw(app, old_refresh, old_csrf)
    assert react_refresh.status_code == 401
    assert "revoked" in react_refresh.json()["detail"].lower()
    assert all(s["revoked_at"] is not None for s in _db_sessions(db_file, user["id"]))

    # Fresh login works normally, while old tokens from before deactivation remain rejected.
    fresh_sess = _login_session(app, USER_EMAIL, USER_PW)
    assert fresh_sess["client"].get("/api/auth/me", headers=fresh_sess["headers"]).status_code == 200
    assert _refresh(fresh_sess).status_code == 200
    assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    post_login_old_refresh = _refresh_raw(app, old_refresh, old_csrf)
    assert post_login_old_refresh.status_code == 401
    assert "revoked" in post_login_old_refresh.json()["detail"].lower()


def test_g_concurrent_login_and_refresh_against_credential_change_and_deactivation(atom_env, monkeypatch):
    import backend.app.services.auth_service as auth_service_mod
    from backend.app.services.auth_service import auth_service
    from backend.app.services.user_service import user_service

    app, db_file, admin, user = atom_env
    caller_sess = _login_session(app, USER_EMAIL, USER_PW)

    # G1. Login racing against change_password: stale login must not leave a usable session behind.
    orig_verify = auth_service_mod.verify_and_check_rehash
    login_verified = threading.Event()
    pw_changed = threading.Event()

    def pause_after_verify(pw: str, pw_hash: str):
        res = orig_verify(pw, pw_hash)
        if pw == USER_PW and not login_verified.is_set():
            login_verified.set()
            pw_changed.wait(timeout=5.0)
        return res

    monkeypatch.setattr(auth_service_mod, "verify_and_check_rehash", pause_after_verify)

    def _stale_login():
        c = TestClient(app)
        return c.post("/api/auth/login", json={"email": USER_EMAIL, "password": USER_PW})

    def _change_pw():
        login_verified.wait(timeout=5.0)
        try:
            r = auth_service.change_password(
                user_id=user["id"],
                current_password=USER_PW,
                new_password=NEW_PW,
                current_session_id=None,
            )
            return r
        finally:
            pw_changed.set()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_login = pool.submit(_stale_login)
        f_change = pool.submit(_change_pw)
        login_res = f_login.result(timeout=10.0)
        f_change.result(timeout=10.0)

    assert login_res.status_code == 401
    # Zero active sessions remain for the user after change_password(current_session_id=None).
    assert all(s["revoked_at"] is not None for s in _db_sessions(db_file, user["id"]))

    # G2. Refresh racing against deactivation: no usable session survives after deactivation.
    monkeypatch.setattr(auth_service_mod, "verify_and_check_rehash", orig_verify)
    victim_sess = _login_session(app, USER_EMAIL, NEW_PW)
    victim_old_access = victim_sess["access_token"]
    victim_old_refresh = victim_sess["refresh_token"]
    victim_old_csrf = victim_sess["csrf_token"]
    assert victim_old_refresh and victim_old_csrf
    barrier = threading.Barrier(2)

    def _do_refresh():
        barrier.wait(timeout=5.0)
        return _refresh(victim_sess)

    def _do_deactivate():
        barrier.wait(timeout=5.0)
        return user_service.update_user(
            user_id=user["id"],
            is_active=False,
            actor_email=ADMIN_EMAIL,
            actor_id=admin["id"],
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_ref = pool.submit(_do_refresh)
        f_deact = pool.submit(_do_deactivate)
        ref_res = f_ref.result(timeout=10.0)
        f_deact.result(timeout=10.0)

    # Regardless of which thread won the SQLite lock first, all sessions are revoked afterwards.
    assert all(s["revoked_at"] is not None for s in _db_sessions(db_file, user["id"]))
    rotated_access = None
    rotated_refresh = None
    rotated_csrf = None
    if ref_res.status_code == 200:
        rotated_access = ref_res.json()["access_token"]
        rotated_refresh = ref_res.cookies.get("aegis_refresh_token")
        rotated_csrf = ref_res.cookies.get("aegis_csrf_token")
        assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {rotated_access}"}).status_code == 401
        assert rotated_refresh and rotated_csrf
        assert _refresh_raw(app, rotated_refresh, rotated_csrf).status_code == 401
    else:
        assert ref_res.status_code == 401

    # Reactivating still keeps both original and any rotated tokens permanently rejected.
    user_service.update_user(
        user_id=user["id"],
        is_active=True,
        actor_email=ADMIN_EMAIL,
        actor_id=admin["id"],
    )
    assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {victim_old_access}"}).status_code == 401
    assert _refresh_raw(app, victim_old_refresh, victim_old_csrf).status_code == 401
    if rotated_access and rotated_refresh and rotated_csrf:
        assert TestClient(app).get("/api/auth/me", headers={"Authorization": f"Bearer {rotated_access}"}).status_code == 401
        r_rot = _refresh_raw(app, rotated_refresh, rotated_csrf)
        assert r_rot.status_code == 401
        assert "revoked" in r_rot.json()["detail"].lower()
