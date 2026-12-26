from collections import defaultdict, deque
import threading
import time

from fastapi import HTTPException, Request

from backend.app.config import settings


def is_trusted_proxy(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    return peer in settings.trusted_proxies_set


def get_client_ip(request: Request) -> str:
    """Resolve client IP without trusting arbitrary X-Forwarded-For headers from untrusted peers."""
    peer = request.client.host if request.client else "unknown"
    if peer in settings.trusted_proxies_set:
        xff = request.headers.get("x-forwarded-for") or ""
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            # Walk right-to-left skipping trusted reverse proxies (e.g., ngrok / nginx / localhost)
            for candidate in reversed(parts):
                if candidate not in settings.trusted_proxies_set:
                    return candidate
            if parts:
                return parts[0]
    return peer


class SlidingWindowRateLimiter:
    """Thread-safe in-memory IP/key throttling."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, *, bucket: str, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        full_key = f"{bucket}:{key}"
        with self._lock:
            q = self._buckets[full_key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                raise HTTPException(
                    status_code=429,
                    detail="Too many authentication requests. Please try again later.",
                )
            q.append(now)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()
