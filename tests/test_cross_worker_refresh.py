from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import textwrap
import time

from fastapi.testclient import TestClient
import pytest


STRONG_ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
JWT_SECRET = "cross-worker-refresh-jwt-secret-with-at-least-32-bytes"
WEBHOOK_SECRET = "cross-worker-webhook-secret"


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "cross_worker_auth.db"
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
        full_name="Refresh Test Admin",
        email="refresh.admin@company.com",
        password=STRONG_ADMIN_PW,
        role="ADMIN",
        is_active=True,
        must_change_password=False,
        created_by="pytest",
    )


def _worker_env(db_file: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["DATABASE_PATH"] = str(db_file)
    env["AUTH_JWT_SECRET"] = JWT_SECRET
    env["ALERTMANAGER_WEBHOOK_SECRET"] = WEBHOOK_SECRET
    env["PYTHONUNBUFFERED"] = "1"
    return env


def test_cross_worker_simultaneous_refresh_rotates_once_and_preserves_family(
    isolated_env: Path,
    tmp_path: Path,
):
    from backend.app.main import app
    from backend.app.services.session_service import session_service, sha256_token

    admin = _provision_admin()
    session_info, _, raw_r0, _ = session_service.create_session(
        user_id=admin["id"],
        ip_address="127.0.0.1",
        user_agent="pytest-cross-worker",
    )
    r0_hash = sha256_token(raw_r0)
    release_flag = tmp_path / "release_worker_1.flag"

    worker_script = textwrap.dedent(
        """
        import json
        import pathlib
        import sys
        import time
        from fastapi import HTTPException

        from backend.app.config import settings
        from backend.app.services.session_service import SessionService

        db_path, raw_rt, mode, release_path = sys.argv[1:5]
        settings.database_path = db_path
        settings.auth_jwt_secret = %r
        settings.auth_secret = %r
        settings.auth_jwt_algorithm = "HS256"
        settings.auth_jwt_issuer = "aegisops"
        settings.auth_jwt_audience = "aegisops-console"
        settings.auth_access_token_minutes = 15
        settings.auth_refresh_token_days = 7

        svc = SessionService()
        if mode == "pause_inside":
            orig_execute = svc._execute_rotation

            def paused_execute(**kwargs):
                print("READY", flush=True)
                flag = pathlib.Path(release_path)
                deadline = time.time() + 10.0
                while not flag.exists() and time.time() < deadline:
                    time.sleep(0.02)
                if not flag.exists():
                    raise RuntimeError("Timed out waiting for release flag")
                return orig_execute(**kwargs)

            svc._execute_rotation = paused_execute

        try:
            res = svc.rotate_refresh_token(
                raw_refresh_token=raw_rt,
                ip_address="127.0.0.1",
                user_agent=f"worker-{mode}",
            )
            print("RESULT:" + json.dumps({
                "status": 200,
                "access_token": res["access_token"],
                "raw_refresh_token": res["raw_refresh_token"],
                "session_id": res["session_id"],
            }), flush=True)
        except HTTPException as exc:
            print("RESULT:" + json.dumps({
                "status": exc.status_code,
                "detail": exc.detail,
            }), flush=True)
        """
    ) % (JWT_SECRET, JWT_SECRET)

    repo_root = Path(__file__).resolve().parents[1]
    env = _worker_env(isolated_env)

    w1 = subprocess.Popen(
        [sys.executable, "-c", worker_script, str(isolated_env), raw_r0, "pause_inside", str(release_flag)],
        cwd=str(repo_root),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        ready_line = w1.stdout.readline().strip()
        assert ready_line == "READY", f"Worker 1 failed before READY: {ready_line!r}, stderr={w1.stderr.read()!r}"

        # Confirm Worker 1 holds the durable cross-process claim in SQLite using hashed token only.
        conn = sqlite3.connect(str(isolated_env))
        conn.row_factory = sqlite3.Row
        try:
            claim = conn.execute(
                "SELECT token_hash, owner_token, expires_at FROM auth_refresh_inflight WHERE token_hash = ?",
                (r0_hash,),
            ).fetchone()
            assert claim is not None
            assert claim["token_hash"] == r0_hash
            assert claim["token_hash"] != raw_r0
        finally:
            conn.close()

        # Worker 2 runs in a completely separate OS process with its own SessionService._inflight.
        w2 = subprocess.run(
            [sys.executable, "-c", worker_script, str(isolated_env), raw_r0, "contender", str(release_flag)],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert w2.returncode == 0, f"Worker 2 exited {w2.returncode}: {w2.stderr}"
        w2_result_line = [ln for ln in w2.stdout.splitlines() if ln.startswith("RESULT:")][-1]
        w2_result = json.loads(w2_result_line.removeprefix("RESULT:"))

        # Release Worker 1 so it finishes rotation and clears its cross-process claim.
        release_flag.write_text("go", encoding="utf-8")
        w1_stdout, w1_stderr = w1.communicate(timeout=15)
        assert w1.returncode == 0, f"Worker 1 exited {w1.returncode}: {w1_stderr}"
        w1_result_line = [ln for ln in w1_stdout.splitlines() if ln.startswith("RESULT:")][-1]
        w1_result = json.loads(w1_result_line.removeprefix("RESULT:"))
    finally:
        if w1.poll() is None:
            release_flag.write_text("go", encoding="utf-8")
            w1.kill()
            w1.wait(timeout=5)

    assert w1_result["status"] == 200
    assert w2_result["status"] == 409
    assert "in progress" in w2_result["detail"].lower()

    raw_r1 = w1_result["raw_refresh_token"]
    access_1 = w1_result["access_token"]
    assert raw_r1 and raw_r1 != raw_r0

    # Verify SQLite state directly: family intact, claim removed, no plaintext tokens persisted.
    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        sess = conn.execute(
            "SELECT id, refresh_token_hash, revoked_at, revoke_reason FROM auth_sessions WHERE id = ?",
            (session_info["id"],),
        ).fetchone()
        assert sess is not None
        assert sess["revoked_at"] is None
        assert sess["revoke_reason"] is None
        assert sess["refresh_token_hash"] == sha256_token(raw_r1)
        assert sess["refresh_token_hash"] != raw_r1

        inflight_count = conn.execute(
            "SELECT COUNT(*) FROM auth_refresh_inflight WHERE token_hash = ?",
            (r0_hash,),
        ).fetchone()[0]
        assert inflight_count == 0

        hist_rows = conn.execute("SELECT token_hash FROM auth_token_history").fetchall()
        assert any(r["token_hash"] == r0_hash for r in hist_rows)
        assert all(r["token_hash"] not in (raw_r0, raw_r1) for r in hist_rows)
    finally:
        conn.close()

    # Winning access token and replacement refresh token remain fully usable.
    with TestClient(app) as client:
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_1}"})
        assert me.status_code == 200
        assert me.json()["email"] == admin["email"]

        csrf = "valid-csrf-token"
        client.cookies.set("aegis_refresh_token", raw_r1)
        client.cookies.set("aegis_csrf_token", csrf)
        r2 = client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf})
        assert r2.status_code == 200
        raw_r2 = r2.cookies.get("aegis_refresh_token")
        assert raw_r2 and raw_r2 != raw_r1


def test_sequential_replay_after_rotation_still_revokes_family(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW})
        assert login.status_code == 200
        r0 = login.cookies.get("aegis_refresh_token")
        csrf_0 = login.cookies.get("aegis_csrf_token")
        assert r0 and csrf_0

        refreshed = client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_0})
        assert refreshed.status_code == 200
        r1 = refreshed.cookies.get("aegis_refresh_token")
        csrf_1 = refreshed.cookies.get("aegis_csrf_token")
        access_1 = refreshed.json()["access_token"]
        assert r1 and r1 != r0

        # Claim must already be released immediately after completion.
        conn = sqlite3.connect(str(isolated_env))
        try:
            remaining = conn.execute(
                "SELECT COUNT(*) FROM auth_refresh_inflight WHERE token_hash = ?",
                (sha256_token(r0),),
            ).fetchone()[0]
            assert remaining == 0
        finally:
            conn.close()

        # Immediate sequential replay of R0 must still trigger reuse detection and revoke the family.
        with TestClient(app) as replay_client:
            replay_client.cookies.set("aegis_refresh_token", r0)
            replay_client.cookies.set("aegis_csrf_token", csrf_0)
            replay = replay_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_0})
            assert replay.status_code == 401
            assert "reuse detected" in replay.json()["detail"].lower()

        conn = sqlite3.connect(str(isolated_env))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                "SELECT revoked_at, revoke_reason FROM auth_sessions WHERE user_id = ?",
                (admin["id"],),
            ).fetchone()
            assert row["revoked_at"] is not None
            assert row["revoke_reason"] == "refresh_token_reuse_detected"
        finally:
            conn.close()

        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_1}"}).status_code == 401
        assert client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_1}).status_code == 401


def test_refresh_409_does_not_clear_cookies_on_http_response(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.session_service import sha256_token

    admin = _provision_admin()
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW})
        assert login.status_code == 200
        r0 = login.cookies.get("aegis_refresh_token")
        csrf_0 = login.cookies.get("aegis_csrf_token")
        assert r0 and csrf_0
        r0_hash = sha256_token(r0)

        # Simulate another worker actively holding the in-flight claim for R0.
        conn = sqlite3.connect(str(isolated_env))
        try:
            conn.execute(
                "INSERT INTO auth_refresh_inflight (token_hash, owner_token, expires_at) VALUES (?, ?, ?)",
                (r0_hash, "other-worker-owner", time.time() + 10.0),
            )
            conn.commit()
        finally:
            conn.close()

        conflict = client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_0})
        assert conflict.status_code == 409

        set_cookie_headers = conflict.headers.get_list("set-cookie")
        for hdr in set_cookie_headers:
            lower = hdr.lower()
            assert "aegis_refresh_token=" not in lower, f"409 must not clear/overwrite refresh cookie: {hdr}"
            assert "aegis_csrf_token=" not in lower, f"409 must not clear/overwrite csrf cookie: {hdr}"

        # Session must remain active and unrotated in SQLite.
        conn = sqlite3.connect(str(isolated_env))
        conn.row_factory = sqlite3.Row
        try:
            sess = conn.execute(
                "SELECT refresh_token_hash, revoked_at FROM auth_sessions WHERE user_id = ?",
                (admin["id"],),
            ).fetchone()
            assert sess["revoked_at"] is None
            assert sess["refresh_token_hash"] == r0_hash
            conn.execute("DELETE FROM auth_refresh_inflight WHERE token_hash = ?", (r0_hash,))
            conn.commit()
        finally:
            conn.close()

        # Once the winning claim clears, a retry with R0 rotates normally (simulating winner).
        ok = client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_0})
        assert ok.status_code == 200


def test_stale_inflight_claim_recovered_after_expiry(isolated_env: Path):
    from backend.app.services.session_service import session_service, sha256_token

    admin = _provision_admin()
    session_info, _, raw_r0, _ = session_service.create_session(
        user_id=admin["id"],
        ip_address="127.0.0.1",
        user_agent="pytest-stale-claim",
    )
    r0_hash = sha256_token(raw_r0)

    conn = sqlite3.connect(str(isolated_env))
    try:
        conn.execute(
            "INSERT INTO auth_refresh_inflight (token_hash, owner_token, expires_at) VALUES (?, ?, ?)",
            (r0_hash, "crashed-worker-token", time.time() - 10.0),
        )
        conn.commit()
    finally:
        conn.close()

    rotated = session_service.rotate_refresh_token(
        raw_refresh_token=raw_r0,
        ip_address="127.0.0.1",
        user_agent="pytest-stale-claim-retry",
    )
    assert rotated["raw_refresh_token"] != raw_r0
    assert rotated["session_id"] == session_info["id"]

    conn = sqlite3.connect(str(isolated_env))
    try:
        remaining = conn.execute(
            "SELECT COUNT(*) FROM auth_refresh_inflight WHERE token_hash = ?",
            (r0_hash,),
        ).fetchone()[0]
        assert remaining == 0
    finally:
        conn.close()


def test_same_worker_concurrent_refresh_still_coalesces(isolated_env: Path):
    from backend.app.services.session_service import session_service, sha256_token

    admin = _provision_admin()
    session_info, _, raw_r0, _ = session_service.create_session(
        user_id=admin["id"],
        ip_address="127.0.0.1",
        user_agent="pytest-same-worker",
    )

    def _do_rotate(_: int) -> dict:
        return session_service.rotate_refresh_token(
            raw_refresh_token=raw_r0,
            ip_address="127.0.0.1",
            user_agent="pytest-same-worker",
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_do_rotate, range(4)))

    refresh_tokens = {r["raw_refresh_token"] for r in results}
    assert len(refresh_tokens) == 1
    assert next(iter(refresh_tokens)) != raw_r0

    conn = sqlite3.connect(str(isolated_env))
    conn.row_factory = sqlite3.Row
    try:
        sess = conn.execute(
            "SELECT revoked_at, refresh_token_hash FROM auth_sessions WHERE id = ?",
            (session_info["id"],),
        ).fetchone()
        assert sess["revoked_at"] is None
        assert sess["refresh_token_hash"] == sha256_token(next(iter(refresh_tokens)))

        remaining = conn.execute(
            "SELECT COUNT(*) FROM auth_refresh_inflight WHERE token_hash = ?",
            (sha256_token(raw_r0),),
        ).fetchone()[0]
        assert remaining == 0
    finally:
        conn.close()
