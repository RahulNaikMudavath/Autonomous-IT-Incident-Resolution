from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import smtplib
from types import SimpleNamespace
from unittest.mock import MagicMock

import jwt
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.app.config import settings


ADMIN_PASS = "Harbor-Lantern-Quartz-Passphrase-2026!"
OP_PASS = "Cedar-Compass-River-Passphrase-2026!"
ANALYST_PASS = "Summit-Glacier-Atlas-Passphrase-2026!"
VIEWER_PASS = "Meadow-Breeze-Aurora-Passphrase-2026!"


@pytest.fixture()
def sec_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "sec_coverage.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("ISOLATED_TEST_MODE", "false")
    monkeypatch.setenv("AUTH_JWT_SECRET", "coverage-jwt-secret-key-min-32-bytes-long")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "coverage-webhook-secret")

    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.email_service import email_service
    from backend.app.api.routes import orchestrator

    settings.database_path = str(db_file)
    settings.gemini_api_key = ""
    settings.execution_mode = "DEMO"
    settings.isolated_test_mode = False
    settings.auth_jwt_secret = "coverage-jwt-secret-key-min-32-bytes-long"
    settings.auth_secret = settings.auth_jwt_secret
    settings.auth_cookie_secure = False
    settings.auth_trusted_proxies = "127.0.0.1,::1,10.0.0.1"
    settings.auth_allowed_origins = "http://localhost:3000,http://127.0.0.1:8000"
    settings.alertmanager_webhook_secret = "coverage-webhook-secret"
    settings.webhook_secret = "coverage-webhook-secret"
    settings.argon2_time_cost = 1
    settings.argon2_memory_cost = 8192
    settings.argon2_parallelism = 1
    settings.smtp_host = ""
    settings.smtp_from_email = ""
    email_service.set_test_adapter(None)
    rate_limiter.clear()
    orchestrator.gemini.configure("")

    from backend.app.db.seed import seed_database
    from backend.app.services.user_service import user_service

    seed_database(force=True)
    users = {
        "admin": user_service.create_user(
            full_name="Security Admin",
            email="sec.admin@company.com",
            password=ADMIN_PASS,
            role="ADMIN",
            must_change_password=False,
        ),
        "operator": user_service.create_user(
            full_name="Incident Operator",
            email="sec.operator@company.com",
            password=OP_PASS,
            role="OPERATOR",
            must_change_password=False,
        ),
        "analyst": user_service.create_user(
            full_name="SOC Analyst",
            email="sec.analyst@company.com",
            password=ANALYST_PASS,
            role="ANALYST",
            must_change_password=False,
        ),
        "viewer": user_service.create_user(
            full_name="Audit Viewer",
            email="sec.viewer@company.com",
            password=VIEWER_PASS,
            role="VIEWER",
            must_change_password=False,
        ),
    }

    from backend.app.main import app

    with TestClient(app) as client:
        yield client, users


def _login(client: TestClient, email: str, password: str) -> tuple[dict[str, str], dict]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    data = res.json()
    return {"Authorization": f"Bearer {data['access_token']}"}, data


def test_rbac_all_four_roles_and_unauthenticated_surface(sec_client):
    client, _users = sec_client

    # Unauthenticated requests must fail with 401 across protected read & mutation routes
    for method, path, body in [
        ("get", "/api/bootstrap", None),
        ("get", "/api/profile", None),
        ("patch", "/api/profile", {"full_name": "Anon"}),
        ("get", "/api/auth/me", None),
        ("get", "/api/auth/sessions", None),
        ("post", "/api/auth/logout-all", None),
        ("get", "/api/users", None),
        ("get", "/api/incidents", None),
        ("get", "/api/audit", None),
        ("get", "/api/kb", None),
    ]:
        res = getattr(client, method)(path, json=body) if body else getattr(client, method)(path)
        assert res.status_code == 401, f"{method.upper()} {path} returned {res.status_code}"

    # Malformed / non-Bearer header rejected with 401
    assert client.get("/api/auth/me", headers={"Authorization": "Basic abc123"}).status_code == 401

    # All 4 roles can read profile and operational console endpoints
    for role_email, role_pw in [
        ("sec.admin@company.com", ADMIN_PASS),
        ("sec.operator@company.com", OP_PASS),
        ("sec.analyst@company.com", ANALYST_PASS),
        ("sec.viewer@company.com", VIEWER_PASS),
    ]:
        hdr, _ = _login(client, role_email, role_pw)
        assert client.get("/api/profile", headers=hdr).status_code == 200
        assert client.get("/api/dashboard", headers=hdr).status_code == 200

    # Non-ADMIN roles (OPERATOR, ANALYST, VIEWER) must be blocked (403) from user management and sensitive mutations
    for non_admin_email, non_admin_pw in [
        ("sec.operator@company.com", OP_PASS),
        ("sec.analyst@company.com", ANALYST_PASS),
        ("sec.viewer@company.com", VIEWER_PASS),
    ]:
        hdr, _ = _login(client, non_admin_email, non_admin_pw)
        assert client.get("/api/users", headers=hdr).status_code == 403
        assert client.post("/api/users", headers=hdr, json={
            "full_name": "Blocked User", "email": "blocked@company.com", "password": OP_PASS, "role": "VIEWER"
        }).status_code == 403
        assert client.post("/api/reset", headers=hdr).status_code == 403
        assert client.post("/api/approvals/APR-2040-2/decide", headers=hdr, json={"action": "approve"}).status_code == 403
        assert client.post("/api/kb", headers=hdr, json={"title": "X", "summary": "Y"}).status_code == 403
        assert client.post("/api/evaluation/run", headers=hdr).status_code == 403


def test_user_routes_and_service_validation_branches(sec_client):
    client, users = sec_client
    ah, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)
    op_id = users["operator"]["id"]
    viewer_id = users["viewer"]["id"]

    # GET /api/users/{id} + 404
    assert client.get(f"/api/users/{op_id}", headers=ah).status_code == 200
    assert client.get("/api/users/nonexistent-id", headers=ah).status_code == 404

    # Deactivate, list inactive, re-activate (clears lockout), and change role
    assert client.post(f"/api/users/{viewer_id}/deactivate", headers=ah).status_code == 200
    inactive_list = client.get("/api/users", headers=ah, params={"status": "inactive"}).json()
    assert any(u["id"] == viewer_id for u in inactive_list["items"])

    act = client.post(f"/api/users/{viewer_id}/activate", headers=ah)
    assert act.status_code == 200
    assert act.json()["is_active"] is True

    # Invalid update payloads (400 / 404 / 409)
    assert client.patch("/api/users/missing-id", headers=ah, json={"full_name": "Ghost"}).status_code == 404
    assert client.patch(f"/api/users/{viewer_id}", headers=ah, json={"full_name": "   "}).status_code == 400
    assert client.patch(f"/api/users/{viewer_id}", headers=ah, json={"email": "not-an-email"}).status_code == 400
    assert client.patch(f"/api/users/{viewer_id}", headers=ah, json={"email": "sec.operator@company.com"}).status_code == 409
    assert client.patch(f"/api/users/{viewer_id}", headers=ah, json={"role": "SUPERUSER"}).status_code == 400

    # Role change + email update succeeds & emits USER_ROLE_CHANGED
    role_up = client.patch(
        f"/api/users/{viewer_id}",
        headers=ah,
        json={"role": "ANALYST", "email": "Updated.Analyst@Company.com", "must_change_password": False},
    )
    assert role_up.status_code == 200
    assert role_up.json()["role"] == "ANALYST"
    assert role_up.json()["email"] == "updated.analyst@company.com"

    # Admin create validation error branches
    assert client.post("/api/users", headers=ah, json={
        "full_name": "  ", "email": "a@b.com", "password": OP_PASS, "role": "VIEWER"
    }).status_code == 400
    assert client.post("/api/users", headers=ah, json={
        "full_name": "Valid Name", "email": "bad-email", "password": OP_PASS, "role": "VIEWER"
    }).status_code == 400
    assert client.post("/api/users", headers=ah, json={
        "full_name": "Valid Name", "email": "good@company.com", "password": OP_PASS, "role": "BAD_ROLE"
    }).status_code == 400
    assert client.post("/api/users", headers=ah, json={
        "full_name": "Valid Name", "email": "good@company.com", "password": "short-14-chars", "role": "VIEWER"
    }).status_code == 400

    # Revoke user sessions + 404
    _login(client, "sec.operator@company.com", OP_PASS)
    rev = client.post(f"/api/users/{op_id}/revoke-sessions", headers=ah)
    assert rev.status_code == 200
    assert rev.json()["revoked_sessions"] >= 1
    assert client.post("/api/users/missing-id/revoke-sessions", headers=ah).status_code == 404

    # Profile invalid full_name & missing user checks
    assert client.patch("/api/profile", headers=ah, json={"full_name": "  "}).status_code == 400
    from backend.app.services.user_service import user_service
    with pytest.raises(HTTPException) as missing_prof:
        user_service.update_own_profile(user_id="no-such-user", full_name="Valid Name")
    assert missing_prof.value.status_code == 404


def test_password_policy_unique_salts_and_error_branches():
    from backend.app.services.password_service import (
        PasswordValidationError,
        hash_password,
        validate_password_policy,
        verify_and_check_rehash,
    )

    pw = "Aurora-Quartz-Harbor-Passphrase-2026!"
    h1 = hash_password(pw)
    h2 = hash_password(pw)
    assert h1.startswith("$argon2id$")
    assert h2.startswith("$argon2id$")
    assert h1 != h2  # Unique per-hash salt

    with pytest.raises(PasswordValidationError, match="valid string"):
        validate_password_policy(None)  # type: ignore[arg-type]
    with pytest.raises(PasswordValidationError, match="exceed"):
        validate_password_policy("X" + "y" * 260)
    with pytest.raises(PasswordValidationError, match="whitespace"):
        validate_password_policy(" " * 18)
    with pytest.raises(PasswordValidationError, match="variety"):
        validate_password_policy("aaaaaaaaaaaaaaa")
    with pytest.raises(PasswordValidationError, match="predictable"):
        validate_password_policy("abcdefghijklmno")
    with pytest.raises(PasswordValidationError, match="name"):
        validate_password_policy("Contains_Kestrel_Passphrase_123!", full_name="Kestrel User")

    assert verify_and_check_rehash("", h1) == (False, False)
    assert verify_and_check_rehash(pw, "$argon2id$corrupted-hash") == (False, False)
    assert verify_and_check_rehash("wrong-password-long-enough", h1) == (False, False)


def test_jwt_validation_logout_and_csrf_cookie_branches(sec_client):
    client, users = sec_client
    from backend.app.security.jwt_manager import decode_access_token
    from backend.app.security.csrf import should_use_secure_cookie

    assert decode_access_token("") is None
    assert decode_access_token("not.a.jwt") is None

    # Token with empty sub/sid claims must fail decoding (line 44)
    empty_sub = jwt.encode(
        {
            "sub": "",
            "sid": "s1",
            "jti": "j0",
            "iat": 1,
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
            "iss": settings.auth_jwt_issuer,
            "aud": settings.auth_jwt_audience,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert decode_access_token(empty_sub) is None

    # Token missing sid claim must fail decoding
    no_sid = jwt.encode(
        {
            "sub": users["admin"]["id"],
            "jti": "j1",
            "iat": 1,
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
            "iss": settings.auth_jwt_issuer,
            "aud": settings.auth_jwt_audience,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert decode_access_token(no_sid) is None

    # Token signed for nonexistent user or deleted session rejected with 401
    ghost_tok = jwt.encode(
        {
            "sub": "nonexistent-user-uuid",
            "sid": "nonexistent-sid",
            "jti": "j2",
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
            "iss": settings.auth_jwt_issuer,
            "aud": settings.auth_jwt_audience,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {ghost_tok}"}).status_code == 401

    # Account deleted from DB after session issued -> 401 (dependencies.py line 84)
    from backend.app.db.database import db_session
    from backend.app.security.jwt_manager import issue_access_token
    from backend.app.services.session_service import session_service

    del_sess, del_tok, _, _ = session_service.create_session(
        user_id=users["viewer"]["id"], ip_address="127.0.0.1", user_agent="pytest"
    )
    # Create an active token pointing to a valid session whose user row is removed without cascade trigger
    with db_session() as conn:
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("DELETE FROM users WHERE id = ?", (users["viewer"]["id"],))
        conn.execute("PRAGMA foreign_keys = ON;")
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {del_tok}"}).status_code == 401
    # Clean up the intentionally orphaned session before subsequent TestClient lifespans run FK checks.
    with db_session() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE user_id = ?", (users["viewer"]["id"],))

    # Re-create viewer user? No need—deactivation test can use operator, or test require_authenticated_user deactivated path:
    ah_tmp, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)
    op_hdr_tmp, _ = _login(client, "sec.operator@company.com", OP_PASS)
    # Direct dependency test on deactivated user account (dependencies.py lines 105-113)
    from backend.app.security.dependencies import AuthenticatedUser, require_authenticated_user
    with pytest.raises(HTTPException) as deact_exc:
        require_authenticated_user(
            AuthenticatedUser(
                id=users["operator"]["id"],
                full_name="Incident Operator",
                email="sec.operator@company.com",
                role="OPERATOR",
                is_active=False,
                must_change_password=False,
                session_id="s-deact",
            )
        )
    assert deact_exc.value.status_code == 401

    # Secure cookie detection via settings, HTTPS scheme, and trusted proxy X-Forwarded-Proto
    fake_req_https = SimpleNamespace(
        url=SimpleNamespace(scheme="https", netloc="example.com"),
        client=SimpleNamespace(host="198.51.100.10"),
        headers={},
    )
    assert should_use_secure_cookie(fake_req_https) is True  # type: ignore[arg-type]

    fake_req_proxy = SimpleNamespace(
        url=SimpleNamespace(scheme="http", netloc="example.com"),
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-proto": "https"},
    )
    assert should_use_secure_cookie(fake_req_proxy) is True  # type: ignore[arg-type]

    try:
        settings.auth_cookie_secure = True
        fake_req_http = SimpleNamespace(
            url=SimpleNamespace(scheme="http", netloc="localhost"),
            client=SimpleNamespace(host="198.51.100.10"),
            headers={},
        )
        assert should_use_secure_cookie(fake_req_http) is True  # type: ignore[arg-type]
    finally:
        settings.auth_cookie_secure = False

    # CSRF Referer check when Origin header is omitted
    login_res = client.post("/api/auth/login", json={"email": "sec.operator@company.com", "password": OP_PASS})
    csrf = login_res.cookies.get("aegis_csrf_token") or ""
    assert client.post(
        "/api/auth/refresh",
        headers={"X-CSRF-Token": csrf, "Referer": "https://evil.example/phish"},
    ).status_code == 403

    # Refresh fails with 401 when CSRF cookie/header valid (not possible if refresh cookie absent)
    with TestClient(client.app) as no_rt_client:
        no_rt_client.cookies.set("aegis_csrf_token", "manual-csrf")
        miss_rt = no_rt_client.post("/api/auth/refresh", headers={"X-CSRF-Token": "manual-csrf"})
        assert miss_rt.status_code == 401

    # Cookie-based logout + Bearer-based logout + logout-all with CSRF cookie
    logout_cookie = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout_cookie.status_code == 200

    # Bearer-only logout
    with TestClient(client.app) as bearer_client:
        bh, _ = _login(bearer_client, "sec.analyst@company.com", ANALYST_PASS)
        bearer_client.cookies.clear()
        assert bearer_client.post("/api/auth/logout", headers=bh).status_code == 200
        assert bearer_client.get("/api/auth/me", headers=bh).status_code == 401

    # Logout-all with both Bearer and CSRF cookies
    with TestClient(client.app) as all_client:
        ah2, _ = _login(all_client, "sec.operator@company.com", OP_PASS)
        csrf2 = all_client.cookies.get("aegis_csrf_token") or ""
        la = all_client.post("/api/auth/logout-all", headers={**ah2, "X-CSRF-Token": csrf2})
        assert la.status_code == 200
        assert la.json()["revoked_sessions"] >= 1


def test_rate_limiter_trusted_proxy_and_session_edge_cases(sec_client):
    client, users = sec_client
    from backend.app.db.database import db_session
    from backend.app.security.rate_limiter import SlidingWindowRateLimiter, get_client_ip
    from backend.app.services.session_service import _parse_utc, session_service

    # Trusted proxy resolution skips trusted reverse-proxy hops; untrusted peer cannot spoof XFF
    trusted_req = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-for": "203.0.113.55, 10.0.0.1"},
    )
    assert get_client_ip(trusted_req) == "203.0.113.55"  # type: ignore[arg-type]

    all_trusted_req = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-for": "10.0.0.1, 127.0.0.1"},
    )
    assert get_client_ip(all_trusted_req) == "10.0.0.1"  # type: ignore[arg-type]

    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.77"),
        headers={"x-forwarded-for": "1.2.3.4"},
    )
    assert get_client_ip(untrusted_req) == "198.51.100.77"  # type: ignore[arg-type]

    limiter = SlidingWindowRateLimiter()
    now_clock = [100.0]
    monkeypatch_time = pytest.MonkeyPatch()
    monkeypatch_time.setattr("backend.app.security.rate_limiter.time.monotonic", lambda: now_clock[0])
    try:
        limiter.check(bucket="test", key="ip1", limit=2, window_seconds=60)
        limiter.check(bucket="test", key="ip1", limit=2, window_seconds=60)
        with pytest.raises(HTTPException) as rate_exc:
            limiter.check(bucket="test", key="ip1", limit=2, window_seconds=60)
        assert rate_exc.value.status_code == 429

        # Advance monotonic clock past window_seconds -> old entries expire and request succeeds cleanly
        now_clock[0] = 170.0
        limiter.check(bucket="test", key="ip1", limit=2, window_seconds=60)
    finally:
        monkeypatch_time.undo()

    # Timestamp parser variants
    assert _parse_utc(None) is None
    assert _parse_utc("not-a-timestamp") is None
    assert _parse_utc("2026-12-20T10:00:00+00:00") is not None

    # Expired session and revoked session branches in SessionService
    s_info, _, raw_rt, _ = session_service.create_session(
        user_id=users["viewer"]["id"], ip_address="127.0.0.1", user_agent="pytest"
    )
    with db_session() as conn:
        conn.execute(
            "UPDATE auth_sessions SET expires_at = '2020-01-01 00:00:00 UTC' WHERE id = ?",
            (s_info["id"],),
        )
    assert session_service.get_active_session(s_info["id"]) is None
    with pytest.raises(HTTPException) as exp_rt:
        session_service.rotate_refresh_token(raw_refresh_token=raw_rt, ip_address="127.0.0.1", user_agent="pytest")
    assert exp_rt.value.status_code == 401

    # Already revoked session rejected on refresh
    with pytest.raises(HTTPException) as rev_rt:
        session_service.rotate_refresh_token(raw_refresh_token=raw_rt, ip_address="127.0.0.1", user_agent="pytest")
    assert rev_rt.value.status_code == 401

    # Missing refresh token / unknown refresh token
    with pytest.raises(HTTPException):
        session_service.rotate_refresh_token(raw_refresh_token="", ip_address="127.0.0.1", user_agent="pytest")
    with pytest.raises(HTTPException):
        session_service.rotate_refresh_token(raw_refresh_token="unknown-token-value", ip_address="127.0.0.1", user_agent="pytest")

    assert session_service.revoke_session_by_refresh_token("") == (None, None)
    assert session_service.revoke_session_by_refresh_token("missing-token") == (None, None)
    with pytest.raises(HTTPException) as not_found_sess:
        session_service.revoke_session(
            session_id="missing-session", acting_user_id=users["admin"]["id"], acting_user_email="sec.admin@company.com"
        )
    assert not_found_sess.value.status_code == 404


def test_email_delivery_smtp_mocking_and_failure_resilience(sec_client, monkeypatch):
    client, users = sec_client
    from backend.app.services.email_service import EmailService, InMemoryTestEmailAdapter, email_service
    from backend.app.services.auth_service import auth_service

    svc = EmailService()
    assert svc.is_configured is False
    assert svc.send_email(to_email="u@company.com", subject="Subj", text_body="Body") is False
    assert svc.send_password_changed_notification(to_email="u@company.com", full_name="User") is False

    # Mock smtplib.SMTP with TLS + login enabled
    fake_smtp_client = MagicMock()
    fake_smtp_cm = MagicMock()
    fake_smtp_cm.__enter__.return_value = fake_smtp_client
    smtp_ctor = MagicMock(return_value=fake_smtp_cm)
    monkeypatch.setattr(smtplib, "SMTP", smtp_ctor)

    settings.smtp_host = "smtp.company.internal"
    settings.smtp_port = 587
    settings.smtp_from_email = "noreply@company.com"
    settings.smtp_username = "smtp-user"
    settings.smtp_password = "smtp-secret-value"
    settings.smtp_use_tls = True
    try:
        assert svc.is_configured is True
        assert svc.send_email(to_email="ops@company.com", subject="Alert", text_body="Details") is True
        smtp_ctor.assert_called_once_with("smtp.company.internal", 587, timeout=10)
        fake_smtp_client.starttls.assert_called_once()
        tls_ctx = fake_smtp_client.starttls.call_args.kwargs.get("context")
        assert tls_ctx is not None
        import ssl
        assert isinstance(tls_ctx, ssl.SSLContext)
        assert tls_ctx.verify_mode == ssl.CERT_REQUIRED
        assert tls_ctx.check_hostname is True
        fake_smtp_client.login.assert_called_once_with("smtp-user", "smtp-secret-value")
        fake_smtp_client.send_message.assert_called_once()

        # Email notification failure during password change notification is caught gracefully
        fake_smtp_client.send_message.side_effect = smtplib.SMTPException("relay unreachable")
        assert svc.send_password_changed_notification(to_email="ops@company.com", full_name="Ops") is False
    finally:
        settings.smtp_host = ""
        settings.smtp_from_email = ""
        settings.smtp_username = ""
        settings.smtp_password = ""

    # Admin initiate password reset via configured email adapter & invalid/deactivated paths
    ah, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)
    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        res_mail = client.post(f"/api/users/{users['operator']['id']}/initiate-password-reset", headers=ah)
        assert res_mail.status_code == 200
        assert res_mail.json()["email_sent"] is True
        assert len(adapter.sent) == 1
    finally:
        email_service.set_test_adapter(None)

    assert client.post("/api/users/missing-user-id/initiate-password-reset", headers=ah).status_code == 404
    client.post(f"/api/users/{users['viewer']['id']}/deactivate", headers=ah)
    assert client.post(f"/api/users/{users['viewer']['id']}/initiate-password-reset", headers=ah).status_code == 409
    client.post(f"/api/users/{users['viewer']['id']}/activate", headers=ah)

    # Admin temporary password validation & inactive user reset completion check (403)
    with pytest.raises(HTTPException) as bad_temp:
        auth_service.initiate_admin_password_reset(
            target_user_id=users["viewer"]["id"],
            temporary_password="short",
            admin_email="sec.admin@company.com",
            admin_id=users["admin"]["id"],
        )
    assert bad_temp.value.status_code == 400


def test_auth_service_validation_and_change_password_branches(sec_client):
    client, users = sec_client
    from backend.app.services.auth_service import auth_service

    # Wrong current password, identical password, weak password
    vh, _ = _login(client, "sec.viewer@company.com", VIEWER_PASS)
    assert client.post("/api/auth/change-password", headers=vh, json={
        "current_password": "Incorrect-Current-Password!",
        "new_password": "Glacier-Lantern-Signal-2026!",
    }).status_code == 401
    assert client.post("/api/auth/change-password", headers=vh, json={
        "current_password": VIEWER_PASS,
        "new_password": VIEWER_PASS,
    }).status_code == 400
    assert client.post("/api/auth/change-password", headers=vh, json={
        "current_password": VIEWER_PASS,
        "new_password": "short",
    }).status_code == 400

    # Blank token or missing login params
    assert client.post("/api/auth/login", json={"email": "   ", "password": VIEWER_PASS}).status_code == 401
    with pytest.raises(HTTPException):
        auth_service.complete_password_reset(raw_token="", new_password="Valid-Long-Passphrase-2026!", ip_address="127.0.0.1")

    # Deactivated user cannot complete reset even with valid token -> 403
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service
    ah, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)
    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        client.post("/api/auth/forgot-password", json={"email": "sec.viewer@company.com"})
        token = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
        client.post(f"/api/users/{users['viewer']['id']}/deactivate", headers=ah)
        res_inactive = client.post("/api/auth/reset-password", json={"token": token, "new_password": "Cobalt-Timber-Passphrase-2026!"})
        assert res_inactive.status_code == 403
    finally:
        email_service.set_test_adapter(None)


def test_concurrent_security_operations(sec_client):
    client, _users = sec_client
    from backend.app.db.database import db_session
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service

    # Concurrent password reset consumption: single-use guarantees ONLY 1 succeeds
    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        client.post("/api/auth/forgot-password", json={"email": "sec.operator@company.com"})
        raw_tok = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
    finally:
        email_service.set_test_adapter(None)

    def _try_reset(idx: int) -> int:
        with TestClient(client.app) as c:
            r = c.post(
                "/api/auth/reset-password",
                json={"token": raw_tok, "new_password": f"Concurrent-Signal-Quartz-Pass-{idx}-2026!"},
            )
            return r.status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        codes = list(pool.map(_try_reset, range(4)))
    assert codes.count(200) == 1
    assert codes.count(400) == 3

    # Audit chain remains intact after concurrent security writes
    with db_session() as conn:
        sec_count = conn.execute("SELECT COUNT(*) FROM audit_events WHERE incident_id = 'SECURITY'").fetchone()[0]
    assert sec_count >= 5
    ah, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)
    assert client.get("/api/audit/verify", headers=ah).json()["verified"] is True


def test_cli_main_and_webhook_secret_auth_modes(tmp_path: Path, monkeypatch, sec_client):
    client, _users = sec_client
    import backend.app.scripts.create_admin as create_admin_mod

    # CLI main error return code on invalid input + success on valid input
    monkeypatch.setattr(create_admin_mod, "provision_admin", lambda: (_ for _ in ()).throw(ValueError("Passwords do not match.")))
    assert create_admin_mod.main() == 1

    monkeypatch.setattr(create_admin_mod, "provision_admin", lambda: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert create_admin_mod.main() == 130

    monkeypatch.setattr(
        create_admin_mod,
        "provision_admin",
        lambda: {"full_name": "CLI Admin", "email": "cli.admin@company.com", "id": "cli-uuid"},
    )
    assert create_admin_mod.main() == 0

    # Webhook shared-secret, x-hub-signature-256, Bearer, and unconfigured 503
    payload = json.dumps({
        "receiver": "ops-am",
        "status": "firing",
        "alerts": [{
            "fingerprint": "fp-cov-1",
            "labels": {"alertname": "HighCPUUtilization", "service": "web-03", "severity": "medium"},
            "annotations": {"summary": "CPU spike", "description": "cpu_utilization > 95%"},
        }],
    }).encode("utf-8")

    # Shared secret header + Bearer secret
    assert client.post(
        "/api/webhooks/alertmanager",
        content=payload,
        headers={"Content-Type": "application/json", "X-Webhook-Secret": "coverage-webhook-secret"},
    ).status_code == 200

    # Second identical delivery increments hit_count deduplication
    dup_res = client.post(
        "/api/webhooks/alertmanager",
        content=payload,
        headers={"Content-Type": "application/json", "Authorization": "Bearer coverage-webhook-secret"},
    )
    assert dup_res.status_code == 200
    assert dup_res.json()["deduplicated"] is True

    # Missing webhook secret -> 503
    prev_sec = settings.alertmanager_webhook_secret
    prev_wh = settings.webhook_secret
    settings.alertmanager_webhook_secret = ""
    settings.webhook_secret = ""
    try:
        assert client.post("/api/webhooks/alertmanager", content=payload).status_code == 503
    finally:
        settings.alertmanager_webhook_secret = prev_sec
        settings.webhook_secret = prev_wh


def test_regression_routes_tools_sandbox_rag_and_mocked_gemini(sec_client, monkeypatch):
    client, _users = sec_client
    ah, _ = _login(client, "sec.admin@company.com", ADMIN_PASS)

    # Read routes + filtering + 404 checks
    assert client.post("/api/notifications/notif-missing/read", headers=ah).status_code == 404
    assert client.get("/api/incidents", headers=ah, params={"severity": "high", "service": "prod-db-02", "agent": "planner"}).status_code == 200
    assert client.get("/api/incidents/INC-2041", headers=ah).status_code == 200
    assert client.get("/api/incidents/INC-MISSING", headers=ah).status_code == 404
    assert client.get("/api/incidents/INC-MISSING/summary", headers=ah).status_code == 404
    assert client.get("/api/approvals", headers=ah, params={"risk": "high", "status": "all"}).status_code == 200
    assert client.get("/api/audit", headers=ah, params={"q": "INC", "agent": "executor", "event_type": "tool-call", "risk": "low"}).status_code == 200
    assert client.get("/api/kb/RB-104", headers=ah).status_code == 200
    assert client.get("/api/kb/RB-MISSING", headers=ah).status_code == 404
    assert client.get("/api/evaluation", headers=ah, params={"range": "30d", "suite": "tls"}).status_code == 200

    # Approval route conflict / 404 / escalate / rollback error mapping
    assert client.post("/api/approvals/APR-MISSING/decide", headers=ah, json={"action": "approve"}).status_code == 404
    assert client.post("/api/incidents/INC-MISSING/escalate", headers=ah, json={}).status_code == 404
    assert client.post("/api/incidents/INC-MISSING/rollback", headers=ah, json={}).status_code == 404
    assert client.post("/api/incidents/INC-2041/decide", headers=ah, json={"action": "invalid"}).status_code == 400
    assert client.post("/api/incidents/INC-2041/decide", headers=ah, json={"action": "request_evidence"}).status_code == 200

    # Idempotency-Key deduplication on ingest
    idem_hdr = {**ah, "Idempotency-Key": "cov-ingest-key-1"}
    r1 = client.post("/api/incidents/ingest", headers=idem_hdr, json={
        "title": "CPU Spike", "service": "web-03", "severity": "Medium", "raw_alerts": ["cpu_utilization > 96%"]
    })
    assert r1.status_code == 200 and not r1.json().get("deduplicated")
    r2 = client.post("/api/incidents/ingest", headers=idem_hdr, json={
        "title": "CPU Spike", "service": "web-03", "severity": "Medium", "raw_alerts": ["cpu_utilization > 96%"]
    })
    assert r2.status_code == 200 and r2.json()["deduplicated"] is True

    # Sandbox fault variants (cpu-spike, service-crash, invalid)
    assert client.post("/api/sandbox/fault", headers=ah, json={"fault_type": "cpu-spike", "dispatch_incident": False}).status_code == 200
    assert client.post("/api/sandbox/fault", headers=ah, json={"fault_type": "service-crash", "dispatch_incident": False}).status_code == 200
    assert client.post("/api/sandbox/fault", headers=ah, json={"fault_type": "bad-fault", "dispatch_incident": False}).status_code == 400
    assert client.post("/api/sandbox/reset", headers=ah).status_code == 200

    # Tools: verified rollback & LIVE protection
    from backend.app.services.tools import AutomationTool, MonitoringTool
    mon = MonitoringTool()
    auto = AutomationTool(mon)
    assert auto.has_verified_rollback("web-03", {"tool_name": "k8s_scale", "rollback_spec": "Scale down"}, execution_mode="LIVE") is False
    assert auto.has_verified_rollback("web-03", {"tool_name": "unknown_tool", "rollback_spec": "Scale down"}) is False
    assert auto.has_verified_rollback("web-03", {"tool_name": "k8s_scale", "rollback_spec": "None"}) is False
    with pytest.raises(PermissionError):
        auto.execute_tool("k8s_scale", "web-03", execution_mode="LIVE")
    with pytest.raises(TimeoutError):
        auto.execute_tool("k8s_scale", "web-03", timeout_seconds=0.0)

    # Mocked GeminiService JSON, text, and embedding generation (zero external network calls)
    from backend.app.services.gemini_client import GeminiService
    gem = GeminiService()
    fake_sdk_client = MagicMock()
    fake_sdk_client.models.generate_content.return_value = SimpleNamespace(
        text='{"root_cause": "mocked root cause"}'
    )
    fake_sdk_client.models.embed_content.return_value = SimpleNamespace(
        embeddings=[SimpleNamespace(values=[0.1, 0.2, 0.3])]
    )
    monkeypatch.setattr("google.genai.Client", lambda api_key: fake_sdk_client)
    assert gem.configure("fake-api-key-for-mock-test", "gemini-3.5-flash-lite") is True
    assert gem.is_live is True
    assert gem.generate_json("sys", "usr", {"root_cause": "fallback"}) == {"root_cause": "mocked root cause"}
    assert gem.generate_text("sys", "usr", "fallback-text") == '{"root_cause": "mocked root cause"}'
    assert gem.embed_text("logrotate disk") == [0.1, 0.2, 0.3]

    # Error fallback paths
    fake_sdk_client.models.generate_content.side_effect = RuntimeError("mock API outage")
    fake_sdk_client.models.embed_content.side_effect = RuntimeError("mock embed outage")
    assert gem.generate_json("sys", "usr", {"root_cause": "fallback"}) == {"root_cause": "fallback"}
    assert gem.generate_text("sys", "usr", "fallback-text") == "fallback-text"
    assert gem.embed_text("logrotate disk") is None
    assert gem.configure("") is False


def test_password_max_length_schemas_follow_settings(monkeypatch):
    from pydantic import ValidationError

    from backend.app.schemas.auth import (
        ChangePasswordRequest,
        LoginRequest,
        ResetPasswordRequest,
    )
    from backend.app.schemas.users import AdminResetPasswordRequest, UserCreateRequest
    from backend.app.services.password_service import PasswordValidationError, validate_password_policy

    for limit in (64, 256, 320):
        monkeypatch.setattr(settings, "max_password_length", limit)
        # Ensure sufficient character variety for password_service policy checks
        allowed = "Aa1!" + ("xZ9@" * (limit // 4 + 1))[: limit - 4]
        too_long = allowed + "!"
        assert len(allowed) == limit
        assert len(too_long) == limit + 1

        # Password policy accepts at limit and rejects over limit
        validate_password_policy(allowed)
        with pytest.raises(PasswordValidationError, match="exceed"):
            validate_password_policy(too_long)

        # Schemas accept at limit
        LoginRequest(email="user@example.com", password=allowed)
        ChangePasswordRequest(current_password=allowed, new_password=allowed)
        ResetPasswordRequest(token="t" * 16, new_password=allowed)
        UserCreateRequest(full_name="Test User", email="user@example.com", password=allowed)
        AdminResetPasswordRequest(temporary_password=allowed)
        AdminResetPasswordRequest(temporary_password=None)

        # Schemas reject over limit
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            LoginRequest(email="user@example.com", password=too_long)
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            ChangePasswordRequest(current_password=too_long, new_password=allowed)
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            ChangePasswordRequest(current_password=allowed, new_password=too_long)
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            ResetPasswordRequest(token="t" * 16, new_password=too_long)
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            UserCreateRequest(full_name="Test User", email="user@example.com", password=too_long)
        with pytest.raises(ValidationError, match=f"must not exceed {limit}"):
            AdminResetPasswordRequest(temporary_password=too_long)


def test_tool_timeout_returns_promptly_without_late_state_mutation(tmp_path: Path, monkeypatch):
    import sqlite3
    import time

    from backend.app.db.seed import seed_database
    from backend.app.services.host_telemetry import SandboxTargetManager
    from backend.app.services.tools import AutomationTool, MonitoringTool

    db_file = tmp_path / "timeout_tools.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    seed_database(force=True)

    mon = MonitoringTool()
    auto = AutomationTool(mon)
    auto.sandbox = SandboxTargetManager(root_dir=tmp_path / "sandbox")

    # 1. Simulated timeout returns well before the 50ms simulated work and does not mutate telemetry.
    before = mon.get_metrics("payments-api")
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        auto.execute_tool(
            "k8s_rollout_restart",
            "payments-api",
            execution_mode="DEMO",
            timeout_seconds=0.01,
            simulate_error="timeout",
        )
    assert time.monotonic() - t0 < 0.045
    time.sleep(0.08)
    after = mon.get_metrics("payments-api")
    assert (after["error_rate_pct"], after["latency_ms"], after["cpu_pct"]) == (
        before["error_rate_pct"],
        before["latency_ms"],
        before["cpu_pct"],
    )

    # 2. Unknown service is not lazy-inserted when execution times out.
    with pytest.raises(TimeoutError):
        auto.execute_tool(
            "k8s_scale",
            "ephemeral-timeout-svc",
            execution_mode="DEMO",
            timeout_seconds=0.01,
            simulate_error="timeout",
        )
    time.sleep(0.08)
    check_conn = sqlite3.connect(str(db_file))
    try:
        count = check_conn.execute(
            "SELECT COUNT(*) FROM service_telemetry WHERE service = ?",
            ("ephemeral-timeout-svc",),
        ).fetchone()[0]
    finally:
        check_conn.close()
    assert count == 0

    # 3. Contended SQLite write lock is bounded by timeout and never overwritten after recovery.
    lock_conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        lock_conn.execute("BEGIN IMMEDIATE")
        lock_conn.execute("UPDATE service_telemetry SET cpu_pct = 91.0 WHERE service = ?", ("web-03",))
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            auto.execute_tool("k8s_scale", "web-03", execution_mode="DEMO", timeout_seconds=0.05)
        assert time.monotonic() - t0 < 0.25
        lock_conn.commit()
    finally:
        lock_conn.close()
    time.sleep(0.08)
    assert mon.get_metrics("web-03")["cpu_pct"] == 91.0

    # 4. Slow monitoring lookup returns by deadline and performs no late mutation after waking.
    orig_get_metrics = mon.get_metrics

    def slow_get_metrics(service: str):
        time.sleep(0.25)
        return orig_get_metrics(service)

    monkeypatch.setattr(mon, "get_metrics", slow_get_metrics)
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        auto.execute_tool("k8s_scale", "web-03", execution_mode="DEMO", timeout_seconds=0.05)
    assert time.monotonic() - t0 < 0.2
    time.sleep(0.3)
    monkeypatch.undo()
    monkeypatch.setattr(settings, "database_path", str(db_file))
    assert mon.get_metrics("web-03")["cpu_pct"] == 91.0

    # 5. SANDBOX timeout leaves archive files and telemetry untouched.
    auto.sandbox.inject_fault("disk-full")
    before_sb = mon.get_metrics("sandbox-target")
    with pytest.raises(TimeoutError):
        auto.execute_tool(
            "ssh_purge_and_reload",
            "sandbox-target",
            execution_mode="SANDBOX",
            timeout_seconds=0.01,
            simulate_error="timeout",
        )
    time.sleep(0.08)
    assert auto.sandbox.get_status()["archive_files"] == 12
    assert mon.get_metrics("sandbox-target")["disk_pct"] == before_sb["disk_pct"]


def test_orchestrator_snapshot_and_probe_errors_enter_shared_recovery(tmp_path: Path, monkeypatch):
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    from backend.app.services.orchestrator import MultiAgentOrchestrator

    db_file = tmp_path / "orch_recovery.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    seed_database(force=True)

    orch = MultiAgentOrchestrator()

    def _create_incident(inc_id: str, service: str, rollback_spec: str = "Restore prior replica count") -> list[dict]:
        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                    opened_at, opened_relative, date_bucket, is_simulated, execution_mode, pipeline_json, evidence_json, validation_json
                ) VALUES (?, ?, ?, ?, 'High', 'Approved', 'Executor', 'executor-01', '2026-01-01T00:00:00+00:00', 'just now', '24h', 0, 'DEMO', '[]', '{}', '{}')
                """,
                (inc_id, f"Test {inc_id}", service, service),
            )
            conn.execute(
                """
                INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
                VALUES (?, 1, '1. Scale service', 'Medium', 'k8s_scale', 'Approved', ?, 'Approved')
                """,
                (inc_id, rollback_spec),
            )
            rows = conn.execute(
                "SELECT * FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
                (inc_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # 1. Pre-execution snapshot failure escalates safely without executing steps.
    steps_snap = _create_incident("INC-SNAP-FAIL", "web-03")
    execute_called = False

    def fail_snapshot(*args, **kwargs):
        raise RuntimeError("snapshot storage unavailable")

    def track_execute(*args, **kwargs):
        nonlocal execute_called
        execute_called = True
        raise AssertionError("execute_tool must not run after snapshot failure")

    monkeypatch.setattr(orch.automation, "capture_snapshot", fail_snapshot)
    monkeypatch.setattr(orch.automation, "execute_tool", track_execute)

    res_snap = orch._execute_and_validate_steps(
        inc_id="INC-SNAP-FAIL",
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_snap,
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Admin",
    )
    assert execute_called is False
    assert res_snap["status"] == "Escalated"
    assert res_snap["validation_passed"] is False
    assert res_snap["transitions"] == ["Executing", "Failed", "Escalated"]
    with db_session() as conn:
        step_status = conn.execute(
            "SELECT status FROM remediation_steps WHERE incident_id = 'INC-SNAP-FAIL' AND step_order = 1"
        ).fetchone()[0]
        inc_status = conn.execute("SELECT status FROM incidents WHERE id = 'INC-SNAP-FAIL'").fetchone()[0]
    assert step_status == "Skipped"
    assert inc_status == "Escalated"

    # 2. Health probe exception after verified mutating step triggers automatic rollback.
    monkeypatch.undo()
    monkeypatch.setattr(settings, "database_path", str(db_file))
    steps_rb = _create_incident("INC-PROBE-RB", "web-03", rollback_spec="Restore prior replica count")
    before_web = orch.monitoring.get_metrics("web-03")

    def fail_probe(*args, **kwargs):
        raise RuntimeError("telemetry endpoint unreachable")

    monkeypatch.setattr(orch.monitoring, "health_probe", fail_probe)
    res_rb = orch._execute_and_validate_steps(
        inc_id="INC-PROBE-RB",
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_rb,
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Admin",
    )
    assert res_rb["status"] == "Rolled Back"
    assert res_rb["validation_passed"] is False
    assert res_rb["transitions"] == ["Executing", "Validating", "Failed", "Rolled Back"]
    after_rb = orch.monitoring.get_metrics("web-03")
    assert after_rb["cpu_pct"] == before_web["cpu_pct"]
    assert after_rb["replica_count"] == before_web["replica_count"]

    # 3. Health probe exception without verified rollback escalates safely.
    steps_esc = _create_incident("INC-PROBE-ESC", "web-03", rollback_spec="none")
    res_esc = orch._execute_and_validate_steps(
        inc_id="INC-PROBE-ESC",
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_esc,
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Admin",
    )
    assert res_esc["status"] == "Escalated"
    assert res_esc["validation_passed"] is False
    assert res_esc["transitions"] == ["Executing", "Validating", "Failed", "Escalated"]


def test_orchestrator_reconciles_partial_and_committed_failed_mutating_steps(tmp_path: Path, monkeypatch):
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    from backend.app.services.host_telemetry import SandboxTargetManager
    from backend.app.services.orchestrator import MultiAgentOrchestrator

    db_file = tmp_path / "orch_reconcile.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    seed_database(force=True)

    orch = MultiAgentOrchestrator()
    orch.automation.sandbox = SandboxTargetManager(root_dir=tmp_path / "sandbox")

    def _create_single_step_inc(
        inc_id: str,
        service: str,
        tool_name: str,
        rollback_spec: str,
        execution_mode: str,
    ) -> list[dict]:
        with db_session() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                    opened_at, opened_relative, date_bucket, is_simulated, execution_mode, pipeline_json, evidence_json, validation_json
                ) VALUES (?, ?, ?, ?, 'High', 'Approved', 'Executor', 'executor-01', '2026-01-01T00:00:00+00:00', 'just now', '24h', 0, ?, '[]', '{}', '{}')
                """,
                (inc_id, f"Test {inc_id}", service, service, execution_mode),
            )
            conn.execute(
                """
                INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
                VALUES (?, 1, '1. Execute mutation', 'High', ?, 'Approved', ?, 'Approved')
                """,
                (inc_id, tool_name, rollback_spec),
            )
            rows = conn.execute(
                "SELECT * FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
                (inc_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    # 1. Partial sandbox mutation before sandbox.execute_action raises is detected and rolled back.
    orch.automation.sandbox.inject_fault("disk-full")
    steps_sb = _create_single_step_inc(
        "INC-SB-PARTIAL",
        "sandbox-target",
        "ssh_purge_and_reload",
        "Restore archived logs from backup snapshot",
        "SANDBOX",
    )

    def partial_sandbox_action(tool_name: str, cancel_check=None):
        first_archive = next(orch.automation.sandbox.logs_dir.glob("*.log.*"))
        first_archive.unlink()
        raise RuntimeError("disk I/O failure mid-purge")

    monkeypatch.setattr(orch.automation.sandbox, "execute_action", partial_sandbox_action)
    res_sb = orch._execute_and_validate_steps(
        inc_id="INC-SB-PARTIAL",
        service="sandbox-target",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_sb,
        validation_checks=[],
        execution_mode="SANDBOX",
        actor="Test Admin",
    )
    assert res_sb["status"] == "Rolled Back"
    assert orch.automation.sandbox.get_status()["archive_files"] == 12

    # 2. Committed telemetry drift when a mutating step raises is detected and restored.
    monkeypatch.undo()
    monkeypatch.setattr(settings, "database_path", str(db_file))
    steps_db = _create_single_step_inc(
        "INC-DB-COMMITTED-FAIL",
        "web-03",
        "k8s_scale",
        "Restore prior replica count",
        "DEMO",
    )
    before_web = orch.monitoring.get_metrics("web-03")

    def mutate_then_raise(*args, **kwargs):
        with db_session() as conn:
            conn.execute(
                "UPDATE service_telemetry SET cpu_pct = 92.5, replica_count = 12 WHERE service = 'web-03'"
            )
        raise RuntimeError("sandbox.execute_action failed after telemetry commit")

    monkeypatch.setattr(orch.automation, "execute_tool", mutate_then_raise)
    res_db = orch._execute_and_validate_steps(
        inc_id="INC-DB-COMMITTED-FAIL",
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_db,
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Admin",
    )
    assert res_db["status"] == "Rolled Back"
    after_web = orch.monitoring.get_metrics("web-03")
    assert after_web["cpu_pct"] == before_web["cpu_pct"]
    assert after_web["replica_count"] == before_web["replica_count"]

    # 3. Drifted failed mutating step with unverified rollback escalates safely instead of rolling back.
    steps_unv = _create_single_step_inc(
        "INC-DB-UNVERIFIED-DRIFT",
        "web-03",
        "k8s_scale",
        "none",
        "DEMO",
    )
    res_unv = orch._execute_and_validate_steps(
        inc_id="INC-DB-UNVERIFIED-DRIFT",
        service="web-03",
        opened_at="2026-01-01T00:00:00+00:00",
        initial_status="Approved",
        steps_to_run=steps_unv,
        validation_checks=[],
        execution_mode="DEMO",
        actor="Test Admin",
    )
    assert res_unv["status"] == "Escalated"
    assert res_unv["transitions"] == ["Executing", "Failed", "Escalated"]

    # 4. Unguarded _run_tool_impl does not commit telemetry when sandbox.execute_action raises.
    monkeypatch.undo()
    monkeypatch.setattr(settings, "database_path", str(db_file))
    orch.automation.sandbox = SandboxTargetManager(root_dir=tmp_path / "sandbox2")
    orch.automation.sandbox.inject_fault("disk-full")
    before_sb = orch.monitoring.get_metrics("sandbox-target")

    def boom_sandbox(tool_name: str, cancel_check=None):
        raise RuntimeError("sandbox failure")

    monkeypatch.setattr(orch.automation.sandbox, "execute_action", boom_sandbox)
    with pytest.raises(RuntimeError, match="sandbox failure"):
        orch.automation._run_tool_impl("ssh_purge_and_reload", "sandbox-target", "SANDBOX")
    after_sb = orch.monitoring.get_metrics("sandbox-target")
    assert after_sb["disk_pct"] == before_sb["disk_pct"]
    assert after_sb["latency_ms"] == before_sb["latency_ms"]


def test_decide_approval_pauses_at_next_approval_gate_without_executing_remaining_plan(tmp_path: Path, monkeypatch):
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    from backend.app.services.orchestrator import MultiAgentOrchestrator

    db_file = tmp_path / "orch_multigate.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    seed_database(force=True)

    orch = MultiAgentOrchestrator()
    inc_id = "INC-MULTIGATE"
    apr_1 = "APR-MULTIGATE-2"
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO incidents (
                id, title, service, service_detail, severity, status, assigned_agent, agent_short,
                opened_at, opened_relative, date_bucket, is_simulated, execution_mode, pipeline_json, evidence_json, validation_json
            ) VALUES (?, 'Multi-gate plan', 'prod-db-02', 'prod-db-02', 'High', 'Awaiting Approval', 'Remediation Planner', 'planner-01', '2026-01-01T00:00:00+00:00', 'just now', '24h', 0, 'DEMO', '[]', '{}', '{"checks": []}')
            """,
            (inc_id,),
        )
        conn.executemany(
            """
            INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (inc_id, 1, "1. Snapshot", "Low", "fs_snapshot_readonly", "Auto-approved by policy", "Read-only", "Auto-Approved"),
                (inc_id, 2, "2. Patch ACL", "Medium", "ansible_acl_patch", "Needs human approval", "Restore ACL", "Needs Approval"),
                (inc_id, 3, "3. Purge logs", "High", "ssh_purge_and_reload", "Needs human approval", "Restore archives", "Needs Approval"),
                (inc_id, 4, "4. Scale check", "Low", "k8s_scale", "Auto-approved by policy", "Restore replicas", "Auto-Approved"),
            ],
        )
        conn.execute(
            """
            INSERT INTO approvals (
                id, incident_id, step_order, risk_tier, agent_short, title, rationale,
                expected_impact, rollback_plan, requested_at, requested_rel, status
            ) VALUES (?, ?, 2, 'Medium', 'planner-01', '2. Patch ACL', 'Needs human approval', 'ACL patch', 'Restore ACL', '2026-01-01T00:00:00+00:00', 'Just now', 'Pending')
            """,
            (apr_1, inc_id),
        )

    # First approval executes only Steps 1 & 2, creates approval for Step 3, and pauses without running Steps 3 or 4.
    executed_tools: list[str] = []
    orig_exec = orch.automation.execute_tool

    def record_exec(tool_name: str, service: str, **kwargs):
        executed_tools.append(tool_name)
        return orig_exec(tool_name, service, **kwargs)

    monkeypatch.setattr(orch.automation, "execute_tool", record_exec)
    first = orch.decide_approval(apr_1, action="approve", actor="Test Admin")
    assert first["incident_status"] == "Awaiting Approval"
    assert first["validation_passed"] is False
    assert first["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Awaiting Approval"]
    next_apr_id = first["next_approval_id"]
    assert next_apr_id == "APR-MULTIGATE-3"
    assert executed_tools == ["fs_snapshot_readonly", "ansible_acl_patch"]

    with db_session() as conn:
        statuses = {
            r["step_order"]: r["status"]
            for r in conn.execute(
                "SELECT step_order, status FROM remediation_steps WHERE incident_id = ? ORDER BY step_order ASC",
                (inc_id,),
            ).fetchall()
        }
        next_apr = conn.execute("SELECT status, step_order FROM approvals WHERE id = ?", (next_apr_id,)).fetchone()
    assert statuses == {1: "Executed", 2: "Executed", 3: "Needs Approval", 4: "Auto-Approved"}
    assert next_apr is not None and next_apr["status"] == "Pending" and next_apr["step_order"] == 3

    # Approving the second gate executes only the remaining Steps 3 & 4 and resolves.
    executed_tools.clear()
    second = orch.decide_approval(next_apr_id, action="approve", actor="Test Admin")
    assert second["incident_status"] == "Resolved"
    assert second["validation_passed"] is True
    assert second["transitions"] == ["Awaiting Approval", "Approved", "Executing", "Validating", "Resolved"]
    assert executed_tools == ["ssh_purge_and_reload", "k8s_scale"]


def test_shared_jwt_secret_persists_across_workers_when_env_unset(tmp_path: Path, monkeypatch):
    from backend.app.config import Settings, _JWT_SECRET_CACHE

    db_file = tmp_path / "shared_jwt.db"
    secret_file = tmp_path / ".jwt_secret"
    monkeypatch.delenv("AUTH_JWT_SECRET", raising=False)
    monkeypatch.delenv("AUTH_SECRET", raising=False)
    _JWT_SECRET_CACHE.clear()

    # Worker 1 & Worker 2 starting with neither env var set must share the same persisted secret.
    w1 = Settings(_env_file=None, database_path=str(db_file), auth_jwt_secret="", auth_secret="")
    w2 = Settings(_env_file=None, database_path=str(db_file), auth_jwt_secret="", auth_secret="")
    s1 = w1.effective_jwt_secret
    assert secret_file.exists()
    assert len(s1) >= 32

    _JWT_SECRET_CACHE.clear()
    s2 = w2.effective_jwt_secret
    assert s2 == s1

    # Explicit AUTH_JWT_SECRET takes precedence and does not create a fallback file.
    isolated_dir = tmp_path / "explicit"
    w3 = Settings(
        _env_file=None,
        database_path=str(isolated_dir / "explicit.db"),
        auth_jwt_secret="explicit-env-signing-secret-with-32-plus-bytes",
        auth_secret="",
    )
    assert w3.effective_jwt_secret == "explicit-env-signing-secret-with-32-plus-bytes"
    assert not (isolated_dir / ".jwt_secret").exists()


def test_alertmanager_webhook_runs_processing_off_event_loop(sec_client, monkeypatch):
    import threading
    from backend.app.api import routes

    client, _users = sec_client
    caller_threads: list[int] = []
    event_loop_thread: list[int] = []
    orig_process = routes._process_alertmanager_webhook
    orig_handler = routes.receive_alertmanager_webhook

    async def capture_loop_thread(request):
        event_loop_thread.append(threading.get_ident())
        return await orig_handler(request)

    def record_worker_thread(request, raw_body: bytes):
        caller_threads.append(threading.get_ident())
        return orig_process(request, raw_body)

    monkeypatch.setattr(routes, "_process_alertmanager_webhook", record_worker_thread)

    payload = json.dumps({
        "receiver": "ops-am",
        "status": "firing",
        "alerts": [{
            "fingerprint": "fp-offload-1",
            "labels": {"alertname": "HighCPUUtilization", "service": "web-03", "severity": "medium"},
            "annotations": {"summary": "CPU spike", "description": "cpu_utilization > 95%"},
        }],
    }).encode("utf-8")

    # Directly verify via asyncio.run on the route coroutine so we observe exact event-loop vs worker thread IDs.
    import asyncio
    from starlette.requests import Request

    async def _receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    req = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/webhooks/alertmanager",
            "headers": [
                (b"content-type", b"application/json"),
                (b"x-webhook-secret", b"coverage-webhook-secret"),
            ],
        },
        receive=_receive,
    )
    res = asyncio.run(capture_loop_thread(req))
    assert res["ok"] is True
    assert res["deduplicated"] is False
    assert len(event_loop_thread) == 1
    assert len(caller_threads) == 1
    assert caller_threads[0] != event_loop_thread[0]


def test_migration_disables_fks_outside_tx_preserves_dependents_and_restores_fks(tmp_path: Path):
    import sqlite3
    from backend.app.db.migrations import run_all_migrations

    # 1. Valid legacy DB with ON DELETE CASCADE dependent rows must preserve incidents and dependents.
    legacy_db = tmp_path / "legacy_fk.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Investigating','Awaiting Approval','Resolved','Rolled Back','Escalated')),
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE remediation_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            step_order INTEGER NOT NULL,
            title TEXT NOT NULL,
            risk_tier TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            policy_label TEXT NOT NULL,
            rollback_spec TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Pending','Approved','Auto-Approved','Needs Approval','Executed','Rejected','Rolled Back'))
        );
        CREATE TABLE timeline_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            agent_name TEXT NOT NULL,
            timestamp_utc TEXT NOT NULL,
            message TEXT NOT NULL,
            tool_call TEXT NOT NULL,
            tool_output TEXT NOT NULL,
            dot_tone TEXT NOT NULL DEFAULT 'primary'
        );
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at)
        VALUES ('INC-FK-1', 'FK preserved outage', 'billing-api', 'billing-01', 'High', 'Resolved', 'Validation', 'validator-01', '2026-01-01T00:00:00+00:00');
        INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
        VALUES ('INC-FK-1', 1, '1. Verify service', 'Low', 'health_probe', 'Auto', 'None', 'Executed');
        INSERT INTO timeline_events (incident_id, agent_name, timestamp_utc, message, tool_call, tool_output)
        VALUES ('INC-FK-1', 'Triage', '00:00:00 UTC', 'Opened', 'correlate()', 'ok');
        """
    )
    conn.execute("PRAGMA foreign_keys = ON;")
    run_all_migrations(conn)
    assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM incidents WHERE id = 'INC-FK-1'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM remediation_steps WHERE incident_id = 'INC-FK-1'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM timeline_events WHERE incident_id = 'INC-FK-1'").fetchone()[0] == 1
    conn.close()

    # 2. Orphaned FK violation aborts before commit, rolls back rebuild, and restores foreign_keys=ON.
    broken_db = tmp_path / "broken_fk.db"
    bconn = sqlite3.connect(str(broken_db))
    bconn.row_factory = sqlite3.Row
    bconn.executescript(
        """
        PRAGMA foreign_keys = OFF;
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Investigating','Awaiting Approval','Resolved','Rolled Back','Escalated')),
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE remediation_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            step_order INTEGER NOT NULL,
            title TEXT NOT NULL,
            risk_tier TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            policy_label TEXT NOT NULL,
            rollback_spec TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Pending','Approved','Auto-Approved','Needs Approval','Executed','Rejected','Rolled Back'))
        );
        INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
        VALUES ('INC-MISSING', 1, '1. Orphan', 'Low', 'health_probe', 'Auto', 'None', 'Executed');
        """
    )
    bconn.execute("PRAGMA foreign_keys = ON;")
    with pytest.raises(sqlite3.IntegrityError, match="Foreign key consistency check failed"):
        run_all_migrations(bconn)
    assert bconn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    assert not bconn.in_transaction
    ddl_after = bconn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone()[0]
    assert "'Executing'" not in ddl_after
    bconn.close()


def test_migration_is_atomic_and_retries_cleanly_after_interruption(tmp_path: Path, monkeypatch):
    import sqlite3
    import backend.app.db.migrations as mig

    db_file = tmp_path / "atomic_mig.db"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    prev_iso = conn.isolation_level
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Investigating','Awaiting Approval','Resolved','Rolled Back','Escalated')),
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE remediation_steps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            step_order INTEGER NOT NULL,
            title TEXT NOT NULL,
            risk_tier TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            policy_label TEXT NOT NULL,
            rollback_spec TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('Pending','Approved','Auto-Approved','Needs Approval','Executed','Rejected','Rolled Back'))
        );
        -- Simulate stale leftover replacement tables from a previously interrupted run.
        CREATE TABLE incidents_migrated (id TEXT);
        CREATE TABLE remediation_steps_migrated (id INTEGER);
        CREATE TABLE schema_migrations_migrated (version INTEGER);
        CREATE TABLE users_migrated (id TEXT);
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at)
        VALUES ('INC-ATOMIC-1', 'Atomic migration test', 'payments-api', 'pay-01', 'High', 'Resolved', 'Validation', 'validator-01', '2026-01-01T00:00:00+00:00');
        INSERT INTO remediation_steps (incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status)
        VALUES ('INC-ATOMIC-1', 1, '1. Verify', 'Low', 'health_probe', 'Auto', 'None', 'Executed');
        """
    )
    conn.execute("PRAGMA foreign_keys = ON;")

    # Fail after table rebuilds and schema statements, right before commit.
    orig_split = mig._split_sql_statements

    def fail_late_split(sql_text: str) -> list[str]:
        return [*orig_split(sql_text), "SELECT * FROM nonexistent_table_to_force_rollback"]

    monkeypatch.setattr(mig, "_split_sql_statements", fail_late_split)
    with pytest.raises(sqlite3.OperationalError, match="nonexistent_table_to_force_rollback"):
        mig.run_all_migrations(conn)

    # Everything (including table rebuilds and schema_migrations creation) must be rolled back atomically.
    assert conn.isolation_level == prev_iso
    assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    assert not conn.in_transaction
    ddl_after_fail = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='incidents'").fetchone()[0]
    assert "'Executing'" not in ddl_after_fail
    assert conn.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM incidents WHERE id = 'INC-ATOMIC-1'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM remediation_steps WHERE incident_id = 'INC-ATOMIC-1'").fetchone()[0] == 1

    # Retrying immediately without manual cleanup must succeed and record versions 1..4.
    monkeypatch.undo()
    mig.run_all_migrations(conn)
    assert conn.isolation_level == prev_iso
    assert conn.execute("PRAGMA foreign_keys;").fetchone()[0] == 1
    assert not conn.in_transaction
    versions = {r[0] for r in conn.execute("SELECT version FROM schema_migrations").fetchall()}
    assert versions == {1, 2, 3, 4, 5, 6, 7, 8, 9}
    assert conn.execute("SELECT COUNT(*) FROM incidents WHERE id = 'INC-ATOMIC-1'").fetchone()[0] == 1
    assert conn.execute("SELECT COUNT(*) FROM remediation_steps WHERE incident_id = 'INC-ATOMIC-1'").fetchone()[0] == 1
    conn.close()


def test_concurrent_failed_logins_do_not_lose_counts_and_lock_on_fifth(tmp_path: Path, monkeypatch):
    import threading
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    from backend.app.services.auth_service import AuthService
    import backend.app.services.auth_service as auth_service_mod
    from backend.app.services.user_service import user_service

    db_file = tmp_path / "concurrent_lockout.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "auth_jwt_secret", "concurrent-lockout-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "concurrent-lockout-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "auth_max_failed_attempts", 5)
    monkeypatch.setattr(settings, "auth_lockout_minutes", 15)
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)
    seed_database(force=True)

    user = user_service.create_user(
        full_name="Concurrent User",
        email="concurrent@company.com",
        password=OP_PASS,
        role="OPERATOR",
        must_change_password=False,
    )

    svc = AuthService()
    barrier = threading.Barrier(5)
    orig_verify = auth_service_mod.verify_and_check_rehash

    def synced_verify(pw: str, pw_hash: str):
        # Force all 5 threads to pass the initial SELECT before any records a failure.
        barrier.wait(timeout=5.0)
        return orig_verify(pw, pw_hash)

    monkeypatch.setattr(auth_service_mod, "verify_and_check_rehash", synced_verify)

    def _fail_login(idx: int) -> int:
        try:
            svc.login(
                email="concurrent@company.com",
                password=f"wrong-password-long-enough-{idx}",
                ip_address="127.0.0.1",
                user_agent="pytest",
            )
            return 200
        except HTTPException as exc:
            return exc.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(_fail_login, range(5)))
    assert statuses == [401, 401, 401, 401, 401]

    with db_session() as conn:
        row = conn.execute(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        lock_events = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE details LIKE '%AUTH_ACCOUNT_LOCKED%'"
        ).fetchone()[0]
    assert row["failed_login_attempts"] == 5
    assert row["locked_until"] is not None
    assert lock_events == 1


def test_login_does_not_overwrite_concurrent_password_reset(tmp_path: Path, monkeypatch):
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    import backend.app.services.auth_service as auth_service_mod
    from backend.app.services.auth_service import AuthService
    from backend.app.services.password_service import hash_password
    from backend.app.services.user_service import user_service

    db_file = tmp_path / "concurrent_reset_login.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "auth_jwt_secret", "concurrent-reset-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "concurrent-reset-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)
    seed_database(force=True)

    user = user_service.create_user(
        full_name="Reset Race User",
        email="race@company.com",
        password=OP_PASS,
        role="OPERATOR",
        must_change_password=False,
    )
    new_hash = hash_password(ADMIN_PASS, enforce_policy=False)
    orig_verify = auth_service_mod.verify_and_check_rehash

    def verify_then_concurrent_reset(pw: str, pw_hash: str):
        # Verify old password succeeds, then simulate a password reset committing before login writes back.
        valid, _needs_rehash = orig_verify(pw, pw_hash)
        with db_session() as conn:
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (new_hash, user["id"]),
            )
        return valid, True

    monkeypatch.setattr(auth_service_mod, "verify_and_check_rehash", verify_then_concurrent_reset)
    svc = AuthService()
    with pytest.raises(HTTPException) as exc:
        svc.login(
            email="race@company.com",
            password=OP_PASS,
            ip_address="127.0.0.1",
            user_agent="pytest",
        )
    assert exc.value.status_code == 401

    with db_session() as conn:
        stored_hash = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()[0]
    assert stored_hash == new_hash


def test_reset_tokens_invalidated_on_password_change_temp_reset_and_email_change(tmp_path: Path, monkeypatch):
    from backend.app.db.database import db_session
    from backend.app.db.seed import seed_database
    from backend.app.services.auth_service import AuthService
    from backend.app.services.email_service import InMemoryTestEmailAdapter, email_service
    from backend.app.services.user_service import user_service

    db_file = tmp_path / "token_invalidation.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "auth_jwt_secret", "token-invalidation-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "token-invalidation-jwt-secret-min-32-bytes")
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)
    seed_database(force=True)

    user = user_service.create_user(
        full_name="Token Inval User",
        email="inval@company.com",
        password=OP_PASS,
        role="OPERATOR",
        must_change_password=False,
    )
    svc = AuthService()
    adapter = InMemoryTestEmailAdapter()
    email_service.set_test_adapter(adapter)
    try:
        # 1. change_password invalidates outstanding reset tokens.
        svc.request_password_reset(email="inval@company.com", ip_address="127.0.0.1")
        tok1 = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
        svc.change_password(
            user_id=user["id"],
            current_password=OP_PASS,
            new_password=ANALYST_PASS,
            current_session_id=None,
        )
        with pytest.raises(HTTPException) as exc1:
            svc.complete_password_reset(raw_token=tok1, new_password=ADMIN_PASS, ip_address="127.0.0.1")
        assert exc1.value.status_code == 400

        # 2. Admin temporary-password reset invalidates outstanding reset tokens.
        svc.request_password_reset(email="inval@company.com", ip_address="127.0.0.1")
        tok2 = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
        svc.initiate_admin_password_reset(
            target_user_id=user["id"],
            temporary_password=VIEWER_PASS,
            admin_email="admin@company.com",
            admin_id="admin-1",
        )
        with pytest.raises(HTTPException) as exc2:
            svc.complete_password_reset(raw_token=tok2, new_password=ADMIN_PASS, ip_address="127.0.0.1")
        assert exc2.value.status_code == 400

        # 3. UserService.update_user changing email invalidates outstanding reset tokens.
        svc.request_password_reset(email="inval@company.com", ip_address="127.0.0.1")
        tok3 = re.search(r"token=([^\s]+)", adapter.sent[-1].text_body).group(1)  # type: ignore[union-attr]
        user_service.update_user(
            user_id=user["id"],
            email="renamed@company.com",
            actor_email="admin@company.com",
            actor_id="admin-1",
        )
        with pytest.raises(HTTPException) as exc3:
            svc.complete_password_reset(raw_token=tok3, new_password=ADMIN_PASS, ip_address="127.0.0.1")
        assert exc3.value.status_code == 400

        with db_session() as conn:
            unused = conn.execute(
                "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = ? AND used_at IS NULL",
                (user["id"],),
            ).fetchone()[0]
        assert unused == 0
    finally:
        email_service.set_test_adapter(None)
