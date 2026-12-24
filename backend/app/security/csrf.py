import hmac
import secrets
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response

from backend.app.config import settings
from backend.app.security.rate_limiter import is_trusted_proxy


REFRESH_COOKIE_NAME = "aegis_refresh_token"
CSRF_COOKIE_NAME = "aegis_csrf_token"


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def should_use_secure_cookie(request: Request) -> bool:
    if settings.auth_cookie_secure:
        return True
    if request.url.scheme == "https":
        return True
    if is_trusted_proxy(request):
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if proto == "https":
            return True
    return False


def set_auth_cookies(
    response: Response,
    request: Request,
    *,
    refresh_token: str,
    csrf_token: str,
) -> None:
    secure = should_use_secure_cookie(request)
    max_age = max(60, int(settings.auth_refresh_token_days) * 86400)
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=max_age,
        path="/api/auth",
        httponly=True,
        secure=secure,
        samesite="lax",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=max_age,
        path="/",
        httponly=False,
        secure=secure,
        samesite="lax",
    )


def clear_auth_cookies(response: Response, request: Request) -> None:
    secure = should_use_secure_cookie(request)
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        path="/api/auth",
        httponly=True,
        secure=secure,
        samesite="lax",
    )
    response.delete_cookie(
        key=CSRF_COOKIE_NAME,
        path="/",
        httponly=False,
        secure=secure,
        samesite="lax",
    )


def validate_csrf_and_origin(request: Request) -> None:
    """Enforce double-submit CSRF validation and allowed origin checks for cookie-auth calls."""
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin:
        request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
        allowed = set(settings.allowed_origins_list)
        allowed.add(request_origin)
        if origin not in allowed:
            raise HTTPException(status_code=403, detail="Origin not permitted")
    else:
        referer = (request.headers.get("referer") or "").strip()
        if referer:
            parsed = urlparse(referer)
            ref_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
            request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
            allowed = set(settings.allowed_origins_list)
            allowed.add(request_origin)
            if ref_origin and ref_origin not in allowed:
                raise HTTPException(status_code=403, detail="Referer origin not permitted")

    cookie_token = (request.cookies.get(CSRF_COOKIE_NAME) or "").strip()
    header_token = (request.headers.get("x-csrf-token") or "").strip()
    if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token")
