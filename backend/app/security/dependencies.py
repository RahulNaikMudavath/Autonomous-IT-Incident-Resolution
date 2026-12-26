from dataclasses import dataclass
import hashlib
import hmac
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.config import settings
from backend.app.db.database import db_session
from backend.app.security.jwt_manager import decode_access_token
from backend.app.services.audit import AuditService
from backend.app.services.session_service import session_service


@dataclass(frozen=True)
class AuthenticatedUser:
    id: str
    full_name: str
    email: str
    role: str
    is_active: bool
    must_change_password: bool
    session_id: str

    @property
    def display_name(self) -> str:
        return self.full_name

    @property
    def username(self) -> str:
        return self.email


def _extract_bearer_token(request: Request) -> str | None:
    auth_header = request.headers.get("authorization") or ""
    if not auth_header:
        return None
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def validate_session(session_id: str) -> dict[str, Any] | None:
    return session_service.get_active_session(session_id)


bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    _credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AuthenticatedUser:
    """Validate Bearer JWT, confirm server-side session is active, and load trusted user role/state from DB."""
    token = _extract_bearer_token(request)
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    claims = decode_access_token(token)
    if not claims:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = str(claims["sub"])
    session_id = str(claims["sid"])

    sess = validate_session(session_id)
    if not sess or sess["user_id"] != user_id:
        raise HTTPException(
            status_code=401,
            detail="Session expired or revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    with db_session() as conn:
        row = conn.execute(
            "SELECT id, full_name, email, role, is_active, must_change_password FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if not row:
        raise HTTPException(
            status_code=401,
            detail="Account not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedUser(
        id=row["id"],
        full_name=row["full_name"],
        email=row["email"],
        role=row["role"],
        is_active=bool(row["is_active"]),
        must_change_password=bool(row["must_change_password"]),
        session_id=session_id,
    )


def require_authenticated_user(
    user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    if not user.is_active:
        AuditService().record_security_event(
            event_code="AUTH_ACCESS_DENIED",
            actor=user.email,
            actor_id=user.id,
            outcome="Blocked",
            risk_tier="High",
            details="Denied request from deactivated user account",
        )
        raise HTTPException(status_code=401, detail="Account is deactivated")
    return user


def require_active_user(
    user: AuthenticatedUser = Depends(require_authenticated_user),
) -> AuthenticatedUser:
    if user.must_change_password:
        raise HTTPException(
            status_code=403,
            detail="Password change required before accessing operational resources.",
        )
    return user


def require_role(*allowed_roles: str) -> Callable[[Request, AuthenticatedUser], AuthenticatedUser]:
    normalized_roles = tuple(r.strip().upper() for r in allowed_roles)

    def _dependency(
        request: Request,
        user: AuthenticatedUser = Depends(require_active_user),
    ) -> AuthenticatedUser:
        if user.role.upper() not in normalized_roles:
            AuditService().record_security_event(
                event_code="AUTH_ACCESS_DENIED",
                actor=user.email,
                actor_id=user.id,
                outcome="Blocked",
                risk_tier="High",
                details=f"Denied {request.method} {request.url.path} for role '{user.role}'",
                metadata={
                    "path": request.url.path,
                    "method": request.method,
                    "role": user.role,
                    "required_roles": list(normalized_roles),
                },
            )
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: requires {' or '.join(normalized_roles)} role",
            )
        return user

    return _dependency


require_admin = require_role("ADMIN")


def verify_webhook_auth(request: Request, raw_body: bytes) -> str:
    """Authenticate machine-to-machine monitoring webhooks independently from interactive sessions."""
    audit = AuditService()
    secret = (settings.effective_webhook_secret or "").strip()
    if not secret:
        audit.record_event(
            incident_id="WEBHOOK",
            agent="Triage",
            event_type="Approval",
            risk_tier="High",
            details=f"Rejected webhook {request.url.path}: webhook secret not configured",
            actor="webhook-guard",
            result="Blocked",
            payload={"path": request.url.path, "reason": "WEBHOOK_SECRET_UNCONFIGURED"},
        )
        raise HTTPException(status_code=503, detail="Webhook authentication is not configured")

    sig_header = (
        request.headers.get("x-aegis-signature")
        or request.headers.get("x-hub-signature-256")
        or ""
    ).strip()
    if sig_header:
        expected_hex = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        provided_hex = sig_header[7:] if sig_header.lower().startswith("sha256=") else sig_header
        if hmac.compare_digest(expected_hex, provided_hex.lower()):
            return "hmac-sha256"
        audit.record_event(
            incident_id="WEBHOOK",
            agent="Triage",
            event_type="Approval",
            risk_tier="High",
            details=f"Rejected webhook {request.url.path}: invalid HMAC signature",
            actor="webhook-guard",
            result="Blocked",
            payload={"path": request.url.path, "reason": "INVALID_HMAC_SIGNATURE"},
        )
        raise HTTPException(status_code=401, detail="Invalid webhook signature")

    token_header = (request.headers.get("x-webhook-secret") or "").strip()
    if not token_header:
        token_header = _extract_bearer_token(request) or ""

    if token_header and hmac.compare_digest(token_header, secret):
        return "shared-secret"

    audit.record_event(
        incident_id="WEBHOOK",
        agent="Triage",
        event_type="Approval",
        risk_tier="High",
        details=f"Rejected unauthenticated webhook request to {request.url.path}",
        actor="webhook-guard",
        result="Blocked",
        payload={"path": request.url.path, "reason": "MISSING_OR_INVALID_WEBHOOK_SECRET"},
    )
    raise HTTPException(status_code=401, detail="Invalid or missing webhook authentication")
