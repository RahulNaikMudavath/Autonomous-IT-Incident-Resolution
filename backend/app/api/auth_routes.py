import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from backend.app.schemas.auth import (
    AuthSessionListResponse,
    AuthUserOut,
    ChangePasswordRequest,
    ForgotPasswordRequest,
    LoginRequest,
    ResetPasswordRequest,
    TokenResponse,
)
from backend.app.security.csrf import (
    REFRESH_COOKIE_NAME,
    clear_auth_cookies,
    generate_csrf_token,
    set_auth_cookies,
    validate_csrf_and_origin,
)
from backend.app.security.dependencies import (
    AuthenticatedUser,
    require_active_user,
    require_authenticated_user,
)
from backend.app.security.rate_limiter import get_client_ip, rate_limiter
from backend.app.services.audit import AuditService
from backend.app.services.auth_service import auth_service
from backend.app.services.email_service import email_service
from backend.app.services.session_service import session_service
from backend.app.services.user_service import user_service


router = APIRouter(prefix="/api/auth", tags=["auth"])
audit_service = AuditService()


@router.get("/capabilities")
def auth_capabilities() -> dict[str, Any]:
    return {
        "email_reset_available": email_service.is_configured,
        "registration_enabled": False,
    }


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    ip_addr = get_client_ip(request)
    rate_limiter.check(bucket="login_ip", key=ip_addr, limit=30, window_seconds=60)
    correlation_id = str(uuid.uuid4())
    result = auth_service.login(
        email=body.email,
        password=body.password,
        ip_address=ip_addr,
        user_agent=request.headers.get("user-agent"),
        correlation_id=correlation_id,
    )
    csrf_token = generate_csrf_token()
    set_auth_cookies(
        response,
        request,
        refresh_token=result["raw_refresh_token"],
        csrf_token=csrf_token,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {
        "access_token": result["access_token"],
        "token_type": "bearer",
        "expires_in": result["expires_in"],
        "user": result["user"],
    }


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(request: Request, response: Response) -> dict[str, Any]:
    ip_addr = get_client_ip(request)
    rate_limiter.check(bucket="refresh_ip", key=ip_addr, limit=60, window_seconds=60)
    validate_csrf_and_origin(request)
    raw_refresh = (request.cookies.get(REFRESH_COOKIE_NAME) or "").strip()
    if not raw_refresh:
        raise HTTPException(status_code=401, detail="Refresh session cookie missing")

    correlation_id = str(uuid.uuid4())
    try:
        rotated = session_service.rotate_refresh_token(
            raw_refresh_token=raw_refresh,
            ip_address=ip_addr,
            user_agent=request.headers.get("user-agent"),
            correlation_id=correlation_id,
        )
    except HTTPException as exc:
        # Preserve the winning response's refresh cookie on concurrent cross-worker refresh conflicts.
        if exc.status_code != 409:
            clear_auth_cookies(response, request)
        raise

    csrf_token = generate_csrf_token()
    set_auth_cookies(
        response,
        request,
        refresh_token=rotated["raw_refresh_token"],
        csrf_token=csrf_token,
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return {
        "access_token": rotated["access_token"],
        "token_type": "bearer",
        "expires_in": rotated["expires_in"],
        "user": rotated["user"],
    }


@router.post("/logout")
def logout(request: Request, response: Response) -> dict[str, Any]:
    raw_refresh = (request.cookies.get(REFRESH_COOKIE_NAME) or "").strip()
    auth_header = (request.headers.get("authorization") or "").strip()
    ip_addr = get_client_ip(request)

    if raw_refresh and not auth_header:
        validate_csrf_and_origin(request)

    revoked_sid: str | None = None
    revoked_uid: str | None = None
    actor_label = "anonymous"

    if raw_refresh:
        revoked_sid, revoked_uid = session_service.revoke_session_by_refresh_token(
            raw_refresh,
            reason="logout",
        )
    if not revoked_sid and auth_header.lower().startswith("bearer "):
        from backend.app.security.jwt_manager import decode_access_token

        claims = decode_access_token(auth_header.split(" ", 1)[1].strip())
        if claims:
            user = user_service.get_user_by_id(str(claims["sub"]))
            if user:
                actor_label = user["email"]
                revoked_uid = user["id"]
                revoked_sid = str(claims["sid"])
                session_service.revoke_session(
                    session_id=revoked_sid,
                    acting_user_id=user["id"],
                    acting_user_email=user["email"],
                    is_admin=False,
                    reason="logout",
                )

    if revoked_uid and actor_label == "anonymous":
        u = user_service.get_user_by_id(revoked_uid)
        if u:
            actor_label = u["email"]

    if revoked_sid:
        audit_service.record_security_event(
            event_code="AUTH_LOGOUT",
            actor=actor_label,
            actor_id=revoked_uid,
            target_id=revoked_sid,
            outcome="Success",
            risk_tier="Low",
            details=f"Logged out session {revoked_sid}",
            metadata={"session_id": revoked_sid, "ip_address": ip_addr},
        )

    clear_auth_cookies(response, request)
    return {"ok": True}


@router.post("/logout-all")
def logout_all(
    request: Request,
    response: Response,
    user: AuthenticatedUser = Depends(require_authenticated_user),
) -> dict[str, Any]:
    if request.cookies.get(REFRESH_COOKIE_NAME) and request.headers.get("x-csrf-token"):
        validate_csrf_and_origin(request)
    count = session_service.revoke_all_user_sessions(
        user_id=user.id,
        reason="logout_all",
        actor_email=user.email,
        actor_id=user.id,
    )
    audit_service.record_security_event(
        event_code="AUTH_LOGOUT",
        actor=user.email,
        actor_id=user.id,
        target_id=user.id,
        outcome="Success",
        risk_tier="Medium",
        details=f"User {user.email} logged out from all sessions ({count} revoked)",
        metadata={"revoked_sessions": count, "ip_address": get_client_ip(request)},
    )
    clear_auth_cookies(response, request)
    return {"ok": True, "revoked_sessions": count}


@router.get("/me", response_model=AuthUserOut)
def get_me(user: AuthenticatedUser = Depends(require_authenticated_user)) -> dict[str, Any]:
    record = user_service.get_user_by_id(user.id)
    if not record:
        raise HTTPException(status_code=404, detail="User not found")
    return record


@router.post("/change-password", response_model=AuthUserOut)
def change_password(
    body: ChangePasswordRequest,
    user: AuthenticatedUser = Depends(require_authenticated_user),
) -> dict[str, Any]:
    return auth_service.change_password(
        user_id=user.id,
        current_password=body.current_password,
        new_password=body.new_password,
        current_session_id=user.session_id,
    )


@router.post("/forgot-password")
def forgot_password(body: ForgotPasswordRequest, request: Request) -> dict[str, Any]:
    ip_addr = get_client_ip(request)
    rate_limiter.check(bucket="forgot_ip", key=ip_addr, limit=10, window_seconds=300)
    rate_limiter.check(bucket="forgot_email", key=body.email.strip().lower(), limit=5, window_seconds=300)
    return auth_service.request_password_reset(email=body.email, ip_address=ip_addr)


@router.post("/reset-password")
def reset_password(body: ResetPasswordRequest, request: Request) -> dict[str, Any]:
    ip_addr = get_client_ip(request)
    rate_limiter.check(bucket="reset_ip", key=ip_addr, limit=15, window_seconds=300)
    return auth_service.complete_password_reset(
        raw_token=body.token,
        new_password=body.new_password,
        ip_address=ip_addr,
    )


@router.get("/sessions", response_model=AuthSessionListResponse)
def list_sessions(user: AuthenticatedUser = Depends(require_active_user)) -> dict[str, Any]:
    items = session_service.list_user_sessions(
        user_id=user.id,
        current_session_id=user.session_id,
    )
    return {"items": items}


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    user: AuthenticatedUser = Depends(require_active_user),
) -> dict[str, Any]:
    return session_service.revoke_session(
        session_id=session_id,
        acting_user_id=user.id,
        acting_user_email=user.email,
        is_admin=False,
        reason="revoked_by_owner",
    )
