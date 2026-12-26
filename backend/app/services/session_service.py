from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import sqlite3
import threading
import time
from typing import Any
import uuid

from fastapi import HTTPException

from backend.app.config import settings
from backend.app.db.database import db_session, immediate_tx
from backend.app.security.jwt_manager import issue_access_token
from backend.app.services.audit import AuditService, utc_iso


def sha256_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _parse_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _future_utc_str(*, days: int = 0, minutes: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(days=days, minutes=minutes)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


class _InflightRefreshSlot:
    def __init__(self) -> None:
        self.event = threading.Event()
        self.result: dict[str, Any] | None = None
        self.error: HTTPException | None = None


class SessionService:
    """Server-side session persistence, refresh token rotation, and reuse detection."""

    def __init__(self) -> None:
        self.audit = AuditService()
        self._tx_lock = threading.Lock()
        self._inflight_lock = threading.Lock()
        self._inflight: dict[str, _InflightRefreshSlot] = {}

    def create_session_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        user_id: str,
        ip_address: str | None,
        user_agent: str | None,
        now: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        """Insert a session row inside an already-open caller transaction (no commit or JWT signing)."""
        session_id = str(uuid.uuid4())
        family_id = str(uuid.uuid4())
        raw_refresh_token = secrets.token_urlsafe(48)
        rt_hash = sha256_token(raw_refresh_token)
        now_str = now or utc_iso()
        expires_at = _future_utc_str(days=settings.auth_refresh_token_days)
        trimmed_ua = (user_agent or "")[:256] or None

        conn.execute(
            """
            INSERT INTO auth_sessions (
                id, user_id, refresh_token_hash, token_family_id,
                created_at, expires_at, last_used_at, revoked_at, revoke_reason,
                ip_address, user_agent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
            """,
            (
                session_id,
                user_id,
                rt_hash,
                family_id,
                now_str,
                expires_at,
                now_str,
                ip_address,
                trimmed_ua,
            ),
        )
        session_info = {
            "id": session_id,
            "user_id": user_id,
            "token_family_id": family_id,
            "created_at": now_str,
            "expires_at": expires_at,
            "last_used_at": now_str,
            "ip_address": ip_address,
            "user_agent": trimmed_ua,
        }
        return session_info, raw_refresh_token

    def create_session(
        self,
        *,
        user_id: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> tuple[dict[str, Any], str, str, int]:
        with self._tx_lock, immediate_tx() as conn:
            session_info, raw_refresh_token = self.create_session_in_tx(
                conn,
                user_id=user_id,
                ip_address=ip_address,
                user_agent=user_agent,
            )

        access_token, expires_in = issue_access_token(user_id=user_id, session_id=session_info["id"])
        return session_info, access_token, raw_refresh_token, expires_in

    def rotate_refresh_token(
        self,
        *,
        raw_refresh_token: str,
        ip_address: str | None,
        user_agent: str | None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """Transactionally rotate refresh token with singleflight concurrent safety and reuse detection."""
        if not raw_refresh_token:
            raise HTTPException(status_code=401, detail="Missing refresh token")

        rt_hash = sha256_token(raw_refresh_token)
        leader = False
        with self._inflight_lock:
            slot = self._inflight.get(rt_hash)
            if slot is None:
                slot = _InflightRefreshSlot()
                self._inflight[rt_hash] = slot
                leader = True

        if not leader:
            slot.event.wait(timeout=5.0)
            if slot.error is not None:
                raise slot.error
            if slot.result is not None:
                return slot.result
            raise HTTPException(status_code=401, detail="Refresh session expired")

        try:
            owner_token = self._claim_cross_process_refresh(rt_hash)
            if owner_token is None:
                raise HTTPException(
                    status_code=409,
                    detail="Token refresh already in progress. Please retry.",
                )
            try:
                result = self._execute_rotation(
                    rt_hash=rt_hash,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    correlation_id=correlation_id,
                )
            finally:
                self._release_cross_process_refresh(rt_hash, owner_token)
            slot.result = result
            return result
        except HTTPException as exc:
            slot.error = exc
            raise
        finally:
            slot.event.set()
            with self._inflight_lock:
                if self._inflight.get(rt_hash) is slot:
                    self._inflight.pop(rt_hash, None)

    def _claim_cross_process_refresh(self, rt_hash: str, lease_seconds: float = 5.0) -> str | None:
        """Atomically claim an in-flight refresh token hash across worker processes."""
        now_ts = time.time()
        owner_token = str(uuid.uuid4())
        expires_at = now_ts + max(0.5, float(lease_seconds))
        with immediate_tx() as conn:
            conn.execute("DELETE FROM auth_refresh_inflight WHERE expires_at <= ?", (now_ts,))
            try:
                conn.execute(
                    "INSERT INTO auth_refresh_inflight (token_hash, owner_token, expires_at) VALUES (?, ?, ?)",
                    (rt_hash, owner_token, expires_at),
                )
                return owner_token
            except sqlite3.IntegrityError:
                return None

    def _release_cross_process_refresh(self, rt_hash: str, owner_token: str) -> None:
        """Release the caller's in-flight refresh claim so sequential replay is detected immediately."""
        with immediate_tx() as conn:
            conn.execute(
                "DELETE FROM auth_refresh_inflight WHERE token_hash = ? AND owner_token = ?",
                (rt_hash, owner_token),
            )

    def _execute_rotation(
        self,
        *,
        rt_hash: str,
        ip_address: str | None,
        user_agent: str | None,
        correlation_id: str | None,
    ) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        trimmed_ua = (user_agent or "")[:256] or None

        reuse_detected_family: str | None = None
        reuse_user_id: str | None = None
        reuse_user_email: str | None = None
        rotated_payload: dict[str, Any] | None = None
        auth_error: tuple[int, str] | None = None

        with self._tx_lock, immediate_tx() as conn:
            sess = conn.execute(
                "SELECT * FROM auth_sessions WHERE refresh_token_hash = ?",
                (rt_hash,),
            ).fetchone()

            if sess is None:
                hist = conn.execute(
                    """
                    SELECT h.session_id, h.token_family_id, s.user_id, u.email
                    FROM auth_token_history h
                    JOIN auth_sessions s ON s.id = h.session_id
                    LEFT JOIN users u ON u.id = s.user_id
                    WHERE h.token_hash = ?
                    """,
                    (rt_hash,),
                ).fetchone()
                if hist is not None:
                    reuse_detected_family = hist["token_family_id"]
                    reuse_user_id = hist["user_id"]
                    reuse_user_email = hist["email"]
                    conn.execute(
                        """
                        UPDATE auth_sessions
                        SET revoked_at = COALESCE(revoked_at, ?),
                            revoke_reason = COALESCE(revoke_reason, 'refresh_token_reuse_detected')
                        WHERE token_family_id = ?
                        """,
                        (now_str, reuse_detected_family),
                    )
                else:
                    auth_error = (401, "Invalid refresh token")
            else:
                if sess["revoked_at"] is not None:
                    auth_error = (401, "Session has been revoked")
                else:
                    exp_dt = _parse_utc(sess["expires_at"])
                    if not exp_dt or exp_dt <= now_dt:
                        conn.execute(
                            "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'expired' WHERE id = ? AND revoked_at IS NULL",
                            (now_str, sess["id"]),
                        )
                        auth_error = (401, "Session expired")
                    else:
                        user = conn.execute(
                            """
                            SELECT id, full_name, email, role, is_active, must_change_password,
                                   locked_until, last_login_at, password_changed_at, created_at, updated_at, created_by
                            FROM users
                            WHERE id = ?
                            """,
                            (sess["user_id"],),
                        ).fetchone()
                        if not user or not int(user["is_active"]):
                            conn.execute(
                                "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'account_inactive' WHERE id = ? AND revoked_at IS NULL",
                                (now_str, sess["id"]),
                            )
                            auth_error = (401, "Account is inactive")
                        else:
                            new_raw_refresh = secrets.token_urlsafe(48)
                            new_rt_hash = sha256_token(new_raw_refresh)
                            new_expires_at = _future_utc_str(days=settings.auth_refresh_token_days)

                            conn.execute(
                                "INSERT OR IGNORE INTO auth_token_history (token_hash, session_id, token_family_id, used_at) VALUES (?, ?, ?, ?)",
                                (rt_hash, sess["id"], sess["token_family_id"], now_str),
                            )
                            cur = conn.execute(
                                """
                                UPDATE auth_sessions
                                SET refresh_token_hash = ?,
                                    expires_at = ?,
                                    last_used_at = ?,
                                    ip_address = COALESCE(?, ip_address),
                                    user_agent = COALESCE(?, user_agent)
                                WHERE id = ? AND revoked_at IS NULL
                                """,
                                (new_rt_hash, new_expires_at, now_str, ip_address, trimmed_ua, sess["id"]),
                            )
                            if cur.rowcount != 1:
                                auth_error = (401, "Session has been revoked")
                            else:
                                access_token, expires_in = issue_access_token(user_id=user["id"], session_id=sess["id"])
                                rotated_payload = {
                                    "access_token": access_token,
                                    "expires_in": expires_in,
                                    "raw_refresh_token": new_raw_refresh,
                                    "session_id": sess["id"],
                                    "user": {
                                        "id": user["id"],
                                        "full_name": user["full_name"],
                                        "email": user["email"],
                                        "role": user["role"],
                                        "is_active": bool(user["is_active"]),
                                        "must_change_password": bool(user["must_change_password"]),
                                        "locked_until": user["locked_until"],
                                        "last_login_at": user["last_login_at"],
                                        "password_changed_at": user["password_changed_at"],
                                        "created_at": user["created_at"],
                                        "updated_at": user["updated_at"],
                                        "created_by": user["created_by"],
                                    },
                                }

        if auth_error is not None:
            raise HTTPException(status_code=auth_error[0], detail=auth_error[1])

        if reuse_detected_family is not None:
            self.audit.record_security_event(
                event_code="AUTH_TOKEN_REUSE_DETECTED",
                actor=reuse_user_email or "unknown",
                actor_id=reuse_user_id,
                target_id=reuse_detected_family,
                outcome="Blocked",
                risk_tier="High",
                correlation_id=correlation_id,
                details=f"Detected refresh token reuse; revoked token family {reuse_detected_family}",
                metadata={"token_family_id": reuse_detected_family, "ip_address": ip_address},
            )
            raise HTTPException(
                status_code=401,
                detail="Refresh token reuse detected. Session family has been revoked.",
            )

        assert rotated_payload is not None
        self.audit.record_security_event(
            event_code="AUTH_TOKEN_REFRESH",
            actor=rotated_payload["user"]["email"],
            actor_id=rotated_payload["user"]["id"],
            target_id=rotated_payload["session_id"],
            outcome="Success",
            risk_tier="Low",
            correlation_id=correlation_id,
            details=f"Rotated refresh token for session {rotated_payload['session_id']}",
            metadata={"session_id": rotated_payload["session_id"], "ip_address": ip_address},
        )
        return rotated_payload

    def get_active_session(self, session_id: str) -> dict[str, Any] | None:
        with db_session() as conn:
            row = conn.execute("SELECT * FROM auth_sessions WHERE id = ?", (session_id,)).fetchone()
        if not row or row["revoked_at"] is not None:
            return None
        exp_dt = _parse_utc(row["expires_at"])
        if not exp_dt or exp_dt <= datetime.now(timezone.utc):
            return None
        return dict(row)

    def revoke_session_by_refresh_token(self, raw_refresh_token: str, reason: str = "logout") -> tuple[str | None, str | None]:
        if not raw_refresh_token:
            return None, None
        rt_hash = sha256_token(raw_refresh_token)
        now_str = utc_iso()
        with self._tx_lock, immediate_tx() as conn:
            sess = conn.execute(
                "SELECT id, user_id, revoked_at FROM auth_sessions WHERE refresh_token_hash = ?",
                (rt_hash,),
            ).fetchone()
            if not sess:
                # Resolve stale refresh tokens rotated concurrently to the same underlying session.
                sess = conn.execute(
                    """
                    SELECT s.id, s.user_id, s.revoked_at
                    FROM auth_token_history h
                    JOIN auth_sessions s ON s.id = h.session_id
                    WHERE h.token_hash = ?
                    """,
                    (rt_hash,),
                ).fetchone()
            if not sess:
                return None, None
            if sess["revoked_at"] is None:
                conn.execute(
                    "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL",
                    (now_str, reason, sess["id"]),
                )
            return sess["id"], sess["user_id"]

    def revoke_session(
        self,
        *,
        session_id: str,
        acting_user_id: str,
        acting_user_email: str,
        is_admin: bool = False,
        reason: str = "revoked_by_user",
    ) -> dict[str, Any]:
        now_str = utc_iso()
        with self._tx_lock, db_session() as conn:
            sess = conn.execute("SELECT * FROM auth_sessions WHERE id = ?", (session_id,)).fetchone()
            if not sess:
                raise HTTPException(status_code=404, detail="Session not found")
            if not is_admin and sess["user_id"] != acting_user_id:
                self.audit.record_security_event(
                    event_code="AUTH_ACCESS_DENIED",
                    actor=acting_user_email,
                    actor_id=acting_user_id,
                    target_id=session_id,
                    outcome="Blocked",
                    risk_tier="High",
                    details="Denied attempt to revoke another user's session",
                    metadata={"target_user_id": sess["user_id"]},
                )
                raise HTTPException(status_code=403, detail="Cannot revoke another user's session")
            if sess["revoked_at"] is None:
                conn.execute(
                    "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ?",
                    (now_str, reason, session_id),
                )
            target_user = sess["user_id"]

        self.audit.record_security_event(
            event_code="AUTH_SESSION_REVOKED",
            actor=acting_user_email,
            actor_id=acting_user_id,
            target_id=session_id,
            outcome="Success",
            risk_tier="Medium",
            details=f"Revoked session {session_id} ({reason})",
            metadata={"target_user_id": target_user, "reason": reason},
        )
        return {"ok": True, "session_id": session_id, "revoked_at": now_str}

    def revoke_all_user_sessions_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        user_id: str,
        reason: str,
        exclude_session_id: str | None = None,
        now_str: str | None = None,
    ) -> int:
        """Revoke active sessions inside an already-open caller transaction (no commit or audit)."""
        ts = now_str or utc_iso()
        if exclude_session_id:
            cur = conn.execute(
                "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
                (ts, reason, user_id, exclude_session_id),
            )
        else:
            cur = conn.execute(
                "UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND revoked_at IS NULL",
                (ts, reason, user_id),
            )
        return int(cur.rowcount or 0)

    def record_sessions_revoked_audit(
        self,
        *,
        user_id: str,
        count: int,
        reason: str,
        actor_email: str,
        actor_id: str | None = None,
    ) -> None:
        self.audit.record_security_event(
            event_code="AUTH_SESSION_REVOKED",
            actor=actor_email,
            actor_id=actor_id,
            target_id=user_id,
            outcome="Success",
            risk_tier="Medium",
            details=f"Revoked {count} active session(s) for user {user_id} ({reason})",
            metadata={"target_user_id": user_id, "revoked_count": count, "reason": reason},
        )

    def revoke_all_user_sessions(
        self,
        *,
        user_id: str,
        reason: str,
        actor_email: str,
        actor_id: str | None = None,
        exclude_session_id: str | None = None,
    ) -> int:
        now_str = utc_iso()
        with self._tx_lock, immediate_tx() as conn:
            count = self.revoke_all_user_sessions_in_tx(
                conn,
                user_id=user_id,
                reason=reason,
                exclude_session_id=exclude_session_id,
                now_str=now_str,
            )

        self.record_sessions_revoked_audit(
            user_id=user_id,
            count=count,
            reason=reason,
            actor_email=actor_email,
            actor_id=actor_id,
        )
        return count

    def list_user_sessions(self, *, user_id: str, current_session_id: str | None) -> list[dict[str, Any]]:
        now_dt = datetime.now(timezone.utc)
        with db_session() as conn:
            rows = conn.execute(
                """
                SELECT id, user_id, created_at, expires_at, last_used_at, revoked_at, revoke_reason, ip_address, user_agent
                FROM auth_sessions
                WHERE user_id = ?
                ORDER BY created_at DESC
                LIMIT 50
                """,
                (user_id,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            exp_dt = _parse_utc(r["expires_at"])
            is_expired = bool(exp_dt and exp_dt <= now_dt)
            is_revoked = r["revoked_at"] is not None
            items.append(
                {
                    "id": r["id"],
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                    "last_used_at": r["last_used_at"],
                    "revoked_at": r["revoked_at"],
                    "revoke_reason": r["revoke_reason"] or ("expired" if is_expired and not is_revoked else None),
                    "ip_address": r["ip_address"],
                    "user_agent": r["user_agent"],
                    "is_current": r["id"] == current_session_id and not is_revoked and not is_expired,
                    "is_active": (not is_revoked) and (not is_expired),
                }
            )
        return items


session_service = SessionService()
