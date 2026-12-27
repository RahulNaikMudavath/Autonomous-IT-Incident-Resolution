from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3

import jwt
import pytest
from fastapi.testclient import TestClient


STRONG_ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
STRONG_OP_PW = "Cedar-Mountain-Signal-Passphrase-2026!"


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "auth_test.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("AUTH_JWT_SECRET", "phase2-jwt-signing-secret-with-at-least-32-bytes")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "phase2-webhook-secret")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.email_service import email_service

    settings.database_path = str(db_file)
    settings.auth_jwt_secret = "phase2-jwt-signing-secret-with-at-least-32-bytes"
    settings.auth_secret = settings.auth_jwt_secret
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


def _provision_sample_admin() -> dict:
    from backend.app.services.user_service import user_service

    return user_service.create_user(
        full_name="Root Admin",
        email="root.admin@company.com",
        password=STRONG_ADMIN_PW,
        role="ADMIN",
        is_active=True,
        must_change_password=False,
        created_by="pytest",
    )


def test_create_admin_cli_and_no_default_credentials(isolated_env: Path):
    from backend.app.db.database import db_session
    from backend.app.scripts.create_admin import provision_admin

    with db_session() as conn:
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    assert user_count == 0, "Seed must never auto-create default admin credentials"

    inputs = iter(["Alice Principal", "Alice.Principal@Company.com"])
    pw_inputs = iter(["short", "short"])
    with pytest.raises(ValueError, match="15"):
        provision_admin(input_fn=lambda _p: next(inputs), getpass_fn=lambda _p: next(pw_inputs))

    mismatch_inputs = iter(["Alice Principal", "Alice.Principal@Company.com"])
    mismatch_pws = iter([STRONG_ADMIN_PW, "Different-Password-123456!"])
    with pytest.raises(ValueError, match="do not match"):
        provision_admin(input_fn=lambda _p: next(mismatch_inputs), getpass_fn=lambda _p: next(mismatch_pws))

    valid_inputs = iter(["Alice Principal", "Alice.Principal@Company.com"])
    valid_pws = iter([STRONG_ADMIN_PW, STRONG_ADMIN_PW])
    created = provision_admin(input_fn=lambda _p: next(valid_inputs), getpass_fn=lambda _p: next(valid_pws))
    assert created["email"] == "alice.principal@company.com"
    assert created["role"] == "ADMIN"

    # Duplicate email via CLI is rejected
    dup_inputs = iter(["Alice Clone", "alice.principal@company.com"])
    with pytest.raises(ValueError, match="already exists"):
        provision_admin(input_fn=lambda _p: next(dup_inputs), getpass_fn=lambda _p: STRONG_ADMIN_PW)


def test_argon2id_password_policy_unicode_long_and_rehash(isolated_env: Path):
    from backend.app.config import settings
    from backend.app.db.database import db_session
    from backend.app.services.password_service import (
        PasswordValidationError,
        hash_password,
        validate_password_policy,
        verify_and_check_rehash,
    )
    from backend.app.services.user_service import user_service

    with pytest.raises(PasswordValidationError):
        validate_password_policy("too-short-14c!")
    with pytest.raises(PasswordValidationError):
        validate_password_policy("password123456789")
    with pytest.raises(PasswordValidationError):
        validate_password_policy("sre_lead_account_supersecret", email="sre_lead@company.com")

    long_unicode_pw = "Correct-Passphrase-日本語-Enterprise-Incidents-Resolve-With-Safety-72+"
    assert len(long_unicode_pw) >= 64
    h1 = hash_password(long_unicode_pw, email="unicode@company.com", full_name="Unicode User")
    assert h1.startswith("$argon2id$")
    ok, needs_rehash = verify_and_check_rehash(long_unicode_pw, h1)
    assert ok is True
    assert needs_rehash is False

    # Ensure there is no silent 72-byte truncation
    assert verify_and_check_rehash(long_unicode_pw + "X", h1)[0] is False

    # Test parameter upgrade rehash on login
    user = user_service.create_user(
        full_name="Rehash Tester",
        email="rehash@company.com",
        password=long_unicode_pw,
        role="OPERATOR",
        must_change_password=False,
    )
    settings.argon2_time_cost = 2
    from backend.app.main import app

    with TestClient(app) as client:
        res = client.post("/api/auth/login", json={"email": "rehash@company.com", "password": long_unicode_pw})
        assert res.status_code == 200

    with db_session() as conn:
        stored_after = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()["password_hash"]
    assert stored_after != h1
    assert ",t=2," in stored_after


def test_jwt_claims_session_validation_and_role_enforcement(isolated_env: Path):
    from backend.app.config import settings
    from backend.app.main import app
    from backend.app.services.user_service import user_service

    admin = _provision_sample_admin()
    analyst = user_service.create_user(
        full_name="Analyst User",
        email="analyst@company.com",
        password=STRONG_OP_PW,
        role="ANALYST",
        must_change_password=False,
    )

    with TestClient(app) as client:
        login_res = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW})
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]

        claims = jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.auth_jwt_algorithm],
            issuer=settings.auth_jwt_issuer,
            audience=settings.auth_jwt_audience,
        )
        for req_claim in ("sub", "sid", "jti", "iat", "exp", "iss", "aud"):
            assert req_claim in claims
        assert claims["sub"] == admin["id"]

        # Wrong issuer/audience/expired tokens fail with 401
        wrong_iss = jwt.encode({**claims, "iss": "evil"}, settings.effective_jwt_secret, algorithm="HS256")
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_iss}"}).status_code == 401

        expired = jwt.encode(
            {**claims, "exp": int((datetime.now(timezone.utc) - timedelta(minutes=2)).timestamp())},
            settings.effective_jwt_secret,
            algorithm="HS256",
        )
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired}"}).status_code == 401

        # Analyst can view operational read data but receives 403 on admin & operational mutation routes
        analyst_login = client.post("/api/auth/login", json={"email": analyst["email"], "password": STRONG_OP_PW})
        a_hdr = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}
        assert client.get("/api/bootstrap", headers=a_hdr).status_code == 200
        assert client.get("/api/users", headers=a_hdr).status_code == 403
        assert client.post("/api/users", headers=a_hdr, json={
            "full_name": "X", "email": "x@company.com", "password": STRONG_OP_PW, "role": "ADMIN"
        }).status_code == 403
        assert client.post("/api/incidents/INC-2041/decide", headers=a_hdr, json={"action": "approve"}).status_code == 403

        # Deactivating user invalidates existing active JWT immediately (even before 15m TTL expires)
        deact = client.post(
            f"/api/users/{analyst['id']}/deactivate",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert deact.status_code == 200
        assert client.get("/api/bootstrap", headers=a_hdr).status_code == 401


def test_refresh_token_rotation_csrf_concurrent_and_reuse_detection(isolated_env: Path):
    from backend.app.db.database import db_session
    from backend.app.main import app
    from backend.app.services.session_service import session_service

    admin = _provision_sample_admin()

    with TestClient(app) as client:
        res = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW})
        assert res.status_code == 200
        rt_cookie_0 = res.cookies.get("aegis_refresh_token")
        csrf_0 = res.cookies.get("aegis_csrf_token")
        assert rt_cookie_0 and csrf_0

        # Refresh token is NOT stored in plaintext in SQLite
        with db_session() as conn:
            row = conn.execute("SELECT refresh_token_hash, token_family_id FROM auth_sessions WHERE user_id = ?", (admin["id"],)).fetchone()
        assert row["refresh_token_hash"] != rt_cookie_0

        # Missing CSRF token rejected with 403
        assert client.post("/api/auth/refresh").status_code == 403

        # Bad Origin rejected with 403
        assert client.post(
            "/api/auth/refresh",
            headers={"X-CSRF-Token": csrf_0, "Origin": "https://attacker.example"},
        ).status_code == 403

        # Valid refresh rotates R0 -> R1
        r1 = client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_0})
        assert r1.status_code == 200
        rt_cookie_1 = r1.cookies.get("aegis_refresh_token")
        assert rt_cookie_1 and rt_cookie_1 != rt_cookie_0

        # Replaying already-rotated R0 sequentially from a stolen client jar triggers token-reuse detection & revokes entire family!
        with TestClient(app) as attacker_client:
            attacker_client.cookies.set("aegis_refresh_token", rt_cookie_0)
            attacker_client.cookies.set("aegis_csrf_token", csrf_0)
            reuse = attacker_client.post(
                "/api/auth/refresh",
                headers={"X-CSRF-Token": csrf_0},
            )
            assert reuse.status_code == 401
            assert "reuse detected" in reuse.json()["detail"].lower()

        # Newer sibling token R1 from the same compromised family is now rejected as revoked
        after_revoke = client.post(
            "/api/auth/refresh",
            headers={"X-CSRF-Token": r1.cookies.get("aegis_csrf_token") or csrf_0},
        )
        assert after_revoke.status_code == 401

    # Direct service-level concurrent refresh test: parallel overlaps share rotation cleanly without revoking family
    _, _, raw_concurrent_rt, _ = session_service.create_session(
        user_id=admin["id"],
        ip_address="127.0.0.1",
        user_agent="pytest-concurrent",
    )
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda _i: session_service.rotate_refresh_token(
                    raw_refresh_token=raw_concurrent_rt,
                    ip_address="127.0.0.1",
                    user_agent="pytest-concurrent",
                ),
                range(4),
            )
        )
    assert len(results) == 4
    rotated_rt = results[0]["raw_refresh_token"]
    assert all(r["raw_refresh_token"] == rotated_rt for r in results)


def test_login_lockout_ip_rate_limit_and_trusted_proxy(isolated_env: Path):
    from backend.app.db.database import db_session
    from backend.app.main import app

    admin = _provision_sample_admin()

    with TestClient(app) as client:
        for _ in range(5):
            r = client.post(
                "/api/auth/login",
                json={"email": admin["email"], "password": "Wrong-Password-Long-Attempt-1!"},
            )
            assert r.status_code == 401
            assert r.json()["detail"] == "Invalid email or password"

        # Valid password must now be rejected identically during lockout (no account enumeration)
        locked_try = client.post(
            "/api/auth/login",
            json={"email": admin["email"], "password": STRONG_ADMIN_PW},
        )
        assert locked_try.status_code == 401
        assert locked_try.json()["detail"] == "Invalid email or password"

        # Verify AUTH_ACCOUNT_LOCKED was audited
        with db_session() as conn:
            lock_audit = conn.execute(
                "SELECT details FROM audit_events WHERE details LIKE '%AUTH_ACCOUNT_LOCKED%'"
            ).fetchone()
            assert lock_audit is not None

            # Simulate temporary lockout expiration -> user can log in again cleanly
            past_ts = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S UTC")
            conn.execute("UPDATE users SET locked_until = ? WHERE id = ?", (past_ts, admin["id"]))

        recovered = client.post(
            "/api/auth/login",
            json={"email": admin["email"], "password": STRONG_ADMIN_PW},
        )
        assert recovered.status_code == 200


def test_user_management_lifecycle_last_admin_guard_and_mass_assignment(isolated_env: Path):
    from backend.app.main import app

    admin = _provision_sample_admin()

    with TestClient(app) as client:
        tok = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW}).json()["access_token"]
        ah = {"Authorization": f"Bearer {tok}"}

        # Last active admin cannot be deactivated or demoted
        assert client.post(f"/api/users/{admin['id']}/deactivate", headers=ah).status_code == 409
        assert client.patch(f"/api/users/{admin['id']}", headers=ah, json={"role": "VIEWER"}).status_code == 409

        # Admin provisions an operator with uppercase email -> normalized lowercase
        created = client.post(
            "/api/users",
            headers=ah,
            json={
                "full_name": "Sam Operator",
                "email": "Sam.Operator@Company.com",
                "password": STRONG_OP_PW,
                "role": "OPERATOR",
                "is_active": True,
                "must_change_password": False,
            },
        )
        assert created.status_code == 201
        op_user = created.json()
        assert op_user["email"] == "sam.operator@company.com"
        assert "password_hash" not in op_user

        # Duplicate email blocked
        dup = client.post(
            "/api/users",
            headers=ah,
            json={
                "full_name": "Sam Duplicate",
                "email": "sam.operator@company.com",
                "password": STRONG_OP_PW,
                "role": "VIEWER",
            },
        )
        assert dup.status_code == 409

        # Mass assignment on profile endpoint rejected (users cannot escalate own role or alter email)
        op_tok = client.post("/api/auth/login", json={"email": "sam.operator@company.com", "password": STRONG_OP_PW}).json()["access_token"]
        oh = {"Authorization": f"Bearer {op_tok}"}
        mass_assign = client.patch("/api/profile", headers=oh, json={"full_name": "Sam Hacked", "role": "ADMIN"})
        assert mass_assign.status_code == 422

        valid_prof = client.patch("/api/profile", headers=oh, json={"full_name": "Sam Updated"})
        assert valid_prof.status_code == 200
        assert valid_prof.json()["full_name"] == "Sam Updated"
        assert valid_prof.json()["role"] == "OPERATOR"

        # Directory listing pagination, stats, and filters reflect SQLite data
        listing = client.get("/api/users", headers=ah, params={"q": "sam", "role": "OPERATOR", "status": "active"})
        assert listing.status_code == 200
        l_json = listing.json()
        assert l_json["stats"]["total"] == 2
        assert l_json["stats"]["active"] == 2
        assert len(l_json["items"]) == 1


def test_session_isolation_logout_and_logout_all(isolated_env: Path):
    from backend.app.main import app
    from backend.app.services.user_service import user_service

    admin = _provision_sample_admin()
    op = user_service.create_user(
        full_name="Session User",
        email="session.user@company.com",
        password=STRONG_OP_PW,
        role="OPERATOR",
        must_change_password=False,
    )

    with TestClient(app) as c_op1, TestClient(app) as c_op2, TestClient(app) as c_admin:
        l1 = c_op1.post("/api/auth/login", json={"email": op["email"], "password": STRONG_OP_PW}).json()
        l2 = c_op2.post("/api/auth/login", json={"email": op["email"], "password": STRONG_OP_PW}).json()
        la = c_admin.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW}).json()

        h1 = {"Authorization": f"Bearer {l1['access_token']}"}
        h2 = {"Authorization": f"Bearer {l2['access_token']}"}
        ha = {"Authorization": f"Bearer {la['access_token']}"}

        op_sessions = c_op1.get("/api/auth/sessions", headers=h1).json()["items"]
        assert len(op_sessions) == 2
        assert sum(1 for s in op_sessions if s["is_current"]) == 1

        # Admin cannot revoke another user's private session via DELETE /api/auth/sessions/{id} (must use admin route)
        target_sid = op_sessions[0]["id"]
        assert c_admin.delete(f"/api/auth/sessions/{target_sid}", headers=ha).status_code == 403

        # Owner revokes other session cleanly
        other_sid = next(s["id"] for s in op_sessions if not s["is_current"])
        assert c_op1.delete(f"/api/auth/sessions/{other_sid}", headers=h1).status_code == 200
        assert c_op2.get("/api/auth/me", headers=h2).status_code == 401

        # logout-all clears remaining session
        assert c_op1.post("/api/auth/logout-all", headers=h1).status_code == 200
        assert c_op1.get("/api/auth/me", headers=h1).status_code == 401


def test_password_change_forced_state_and_reset_workflow(isolated_env: Path):
    from backend.app.db.database import db_session
    from backend.app.main import app
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service

    admin = _provision_sample_admin()

    with TestClient(app) as client:
        ah = {"Authorization": f"Bearer {client.post('/api/auth/login', json={'email': admin['email'], 'password': STRONG_ADMIN_PW}).json()['access_token']}"}

        # SMTP unconfigured: capabilities reflects unavailability and forgot-password returns 503 explicitly
        caps = client.get("/api/auth/capabilities").json()
        assert caps["email_reset_available"] is False
        assert client.post("/api/auth/forgot-password", json={"email": admin["email"]}).status_code == 503

        # Admin creates user requiring password change
        created = client.post(
            "/api/users",
            headers=ah,
            json={
                "full_name": "Forced Change",
                "email": "forced@company.com",
                "password": STRONG_OP_PW,
                "role": "VIEWER",
                "must_change_password": True,
            },
        ).json()

        # Sign in as forced user -> operational /api/bootstrap is blocked (403) until password changed
        tok_f = client.post("/api/auth/login", json={"email": "forced@company.com", "password": STRONG_OP_PW}).json()["access_token"]
        fh = {"Authorization": f"Bearer {tok_f}"}
        assert client.get("/api/bootstrap", headers=fh).status_code == 403

        new_perm_pw = "River-Lantern-Compass-Horizon-2026!"
        cp = client.post(
            "/api/auth/change-password",
            headers=fh,
            json={"current_password": STRONG_OP_PW, "new_password": new_perm_pw},
        )
        assert cp.status_code == 200
        assert cp.json()["must_change_password"] is False
        assert client.get("/api/bootstrap", headers=fh).status_code == 200

        # Admin-assisted reset when SMTP unavailable issues temporary forced-change password & revokes sessions
        admin_reset = client.post(f"/api/users/{created['id']}/initiate-password-reset", headers=ah)
        assert admin_reset.status_code == 200
        ar_json = admin_reset.json()
        assert ar_json["delivery_method"] == "admin_temporary_password"
        assert ar_json["email_sent"] is False
        assert ar_json["must_change_password"] is True
        temp_pw = ar_json["temporary_password"]
        assert client.get("/api/bootstrap", headers=fh).status_code == 401

        # Isolated test email adapter verifies secure forgot-password + single-use token reset flow
        adapter = InMemoryTestEmailAdapter()
        email_service.set_test_adapter(adapter)
        try:
            assert client.get("/api/auth/capabilities").json()["email_reset_available"] is True

            # Generic response for nonexistent AND active account
            r_missing = client.post("/api/auth/forgot-password", json={"email": "nobody@company.com"})
            r_real = client.post("/api/auth/forgot-password", json={"email": "forced@company.com"})
            assert r_missing.status_code == 200
            assert r_real.status_code == 200
            assert r_missing.json() == r_real.json()
            assert len(adapter.sent) == 1

            # Expired reset token is rejected cleanly (400) before single-use success
            client.post("/api/auth/forgot-password", json={"email": "forced@company.com"})
            expired_match = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body)
            assert expired_match is not None
            expired_token = expired_match.group(1)
            with db_session() as conn:
                conn.execute(
                    "UPDATE password_reset_tokens SET expires_at = '2020-01-01 00:00:00 UTC' WHERE user_id = ? AND used_at IS NULL",
                    (created["id"],),
                )
            exp_res = client.post(
                "/api/auth/reset-password",
                json={"token": expired_token, "new_password": "Never-Accepted-Expired-Passphrase-2026!"},
            )
            assert exp_res.status_code == 400
            assert "expired" in exp_res.json()["detail"].lower()

            # Request fresh reset token, complete reset -> single use enforced
            client.post("/api/auth/forgot-password", json={"email": "forced@company.com"})
            match = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body)
            assert match is not None
            raw_reset_token = match.group(1)

            # Audit log and reset table must NOT contain raw reset token or plaintext temporary password
            with db_session() as conn:
                audit_dump = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit_events").fetchall()])
                assert raw_reset_token not in audit_dump
                assert temp_pw not in audit_dump
                stored_tok = conn.execute("SELECT token_hash FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL", (created["id"],)).fetchone()
                assert stored_tok["token_hash"] != raw_reset_token

            # Complete reset -> single use enforced
            final_pw = "Brand-New-Post-Reset-Passphrase-2026-Verified!"
            done = client.post("/api/auth/reset-password", json={"token": raw_reset_token, "new_password": final_pw})
            assert done.status_code == 200
            assert client.post("/api/auth/reset-password", json={"token": raw_reset_token, "new_password": final_pw + "2"}).status_code == 400
            assert client.post("/api/auth/login", json={"email": "forced@company.com", "password": final_pw}).status_code == 200
        finally:
            email_service.set_test_adapter(None)


def test_reset_preserves_auth_tables_and_audit_redacts_secrets(isolated_env: Path):
    from backend.app.db.database import db_session
    from backend.app.main import app

    admin = _provision_sample_admin()
    with TestClient(app) as client:
        tok = client.post("/api/auth/login", json={"email": admin["email"], "password": STRONG_ADMIN_PW}).json()["access_token"]
        ah = {"Authorization": f"Bearer {tok}"}

        reset_res = client.post("/api/reset", headers=ah)
        assert reset_res.status_code == 200

        with db_session() as conn:
            users = conn.execute("SELECT email FROM users").fetchall()
            assert [u["email"] for u in users] == [admin["email"]]
            sessions = conn.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id = ?", (admin["id"],)).fetchone()[0]
            assert sessions >= 1
            audit_blob = json.dumps([dict(r) for r in conn.execute("SELECT * FROM audit_events").fetchall()])
            assert STRONG_ADMIN_PW not in audit_blob
            assert tok not in audit_blob

        verify = client.get("/api/audit/verify", headers=ah)
        assert verify.status_code == 200
        assert verify.json()["verified"] is True


def test_phase1_to_phase2_sqlite_migration_preserves_history(tmp_path: Path):
    phase1_db = tmp_path / "phase1_upgrade.db"
    conn = sqlite3.connect(str(phase1_db))
    conn.executescript(
        """
        CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        INSERT INTO schema_migrations VALUES (1, 'baseline_schema', '2026-12-01 00:00:00 UTC');
        INSERT INTO schema_migrations VALUES (2, 'incidents_workflow_states_and_execution_mode', '2026-12-01 00:00:00 UTC');
        INSERT INTO schema_migrations VALUES (3, 'remediation_steps_failure_states', '2026-12-01 00:00:00 UTC');
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            date_bucket TEXT NOT NULL DEFAULT '24h',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            execution_mode TEXT NOT NULL DEFAULT 'DEMO',
            alert_fingerprint TEXT,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE users (
            username TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at)
        VALUES ('INC-P1-99', 'Preserved Phase 1 Incident', 'orders-api', 'orders-01', 'High', 'Resolved', 'Validation', 'validator-01', '2026-12-07 00:00:00 UTC');
        INSERT INTO users (username, display_name, role, password_hash, is_active, created_at)
        VALUES ('admin', 'Alex Kim', 'admin', 'pbkdf2_placeholder', 1, '2026-12-07 00:00:00 UTC');
        """
    )
    conn.commit()
    conn.close()

    from backend.app.config import settings
    from backend.app.db.database import init_db

    prev_db = settings.database_path
    settings.database_path = str(phase1_db)
    try:
        init_db()
        # Running init_db a second time verifies idempotency
        init_db()
        upgraded = sqlite3.connect(str(phase1_db))
        upgraded.row_factory = sqlite3.Row
        inc = upgraded.execute("SELECT id, title FROM incidents WHERE id = 'INC-P1-99'").fetchone()
        assert inc is not None and inc["title"] == "Preserved Phase 1 Incident"

        migrated_user = upgraded.execute("SELECT email, role, is_active FROM users WHERE full_name = 'Alex Kim'").fetchone()
        assert migrated_user is not None
        assert migrated_user["role"] == "ADMIN"
        assert migrated_user["is_active"] == 0  # Legacy placeholder without real email deactivated safely

        mig_versions = [
            r["version"]
            for r in upgraded.execute("SELECT version FROM schema_migrations ORDER BY version ASC").fetchall()
        ]
        assert mig_versions == [1, 2, 3, 4, 5, 6, 7, 8, 9]
        upgraded.close()
    finally:
        settings.database_path = prev_db
