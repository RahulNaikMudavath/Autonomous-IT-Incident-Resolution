from datetime import datetime, timedelta, timezone
from typing import Any
import uuid

import jwt
from jwt import InvalidTokenError

from backend.app.config import settings


def issue_access_token(*, user_id: str, session_id: str) -> tuple[str, int]:
    """Issue a short-lived signed JWT containing only standard identity and session claims."""
    now = datetime.now(timezone.utc)
    ttl_seconds = max(60, int(settings.auth_access_token_minutes) * 60)
    exp = now + timedelta(seconds=ttl_seconds)
    payload: dict[str, Any] = {
        "sub": user_id,
        "sid": session_id,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "iss": settings.auth_jwt_issuer,
        "aud": settings.auth_jwt_audience,
    }
    token = jwt.encode(payload, settings.effective_jwt_secret, algorithm=settings.auth_jwt_algorithm)
    return token, ttl_seconds


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Strictly verify JWT signature, issuer, audience, expiration, and required claims."""
    if not token or not isinstance(token, str):
        return None
    try:
        payload = jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.auth_jwt_algorithm],
            issuer=settings.auth_jwt_issuer,
            audience=settings.auth_jwt_audience,
            options={"require": ["sub", "sid", "jti", "iat", "exp", "iss", "aud"]},
            leeway=0,
        )
        if not payload.get("sub") or not payload.get("sid"):
            return None
        return payload
    except InvalidTokenError:
        return None
