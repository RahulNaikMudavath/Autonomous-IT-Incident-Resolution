from datetime import datetime, timedelta, timezone
import secrets
from typing import Any
import uuid

from fastapi import HTTPException

from backend.app.config import settings
from backend.app.db.database import db_session
from backend.app.services.audit import AuditService, utc_iso
from backend.app.services.email_service import email_service
from backend.app.services.password_service import (
    PasswordValidationError,
    hash_password,
    validate_password_policy,
    verify_and_check_rehash,
)
from backend.app.services.session_service import _parse_utc, session_service, sha256_token
from backend.app.services.user_service import _public_user_dict


# Pre-computed dummy Argon2id hash used when email does not exist so timing matches real lookup
_DUMMY_HASH = hash_password("Dummy!TimingMitigationPassphrase#9999", enforce_policy=False)


class AuthService:
    """Enterprise authentication, lockout protection, password changes, and resets."""

    def __init__(self) -> None:
        self.audit = AuditService()

    def login(
        self,
        *,
        email: str,
        password: str,
        ip_address: str | None,
        user_agent: str | None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        norm_email = (email or "").strip().lower()
        if not norm_email or not password:
            raise HTTPException(status_code=401, detail="Invalid email or password")

        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

        with db_session() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE email = ? COLLATE NOCASE",
                (norm_email,),
            ).fetchone()

        if not row:
            verify_and_check_rehash(password, _DUMMY_HASH)
            self.audit.record_security_event(
                event_code="AUTH_LOGIN_FAILED",
                actor=norm_email,
                outcome="Failed",
                risk_tier="Medium",
                correlation_id=correlation_id,
                details="Failed authentication attempt (unknown account)",
                metadata={"reason": "INVALID_CREDENTIALS", "ip_address": ip_address},
            )
            raise HTTPException(status_code=401, detail="Invalid email or password")

        locked_until_dt = _parse_utc(row["locked_until"])
        if locked_until_dt and locked_until_dt > now_dt:
            self.audit.record_security_event(
                event_code="AUTH_LOGIN_FAILED",
                actor=row["email"],
                actor_id=row["id"],
                outcome="Blocked",
                risk_tier="High",
                correlation_id=correlation_id,
                details="Blocked login attempt while temporary lockout is active",
                metadata={"reason": "ACCOUNT_LOCKED", "ip_address": ip_address},
            )
            raise HTTPException(status_code=401, detail="Invalid email or password")

        # Expired lockout resets automatically cleanly before checking credentials
        prior_failures = 0 if (locked_until_dt and locked_until_dt <= now_dt) else int(row["failed_login_attempts"] or 0)

        valid_pw, needs_rehash = verify_and_check_rehash(password, row["password_hash"])
        if not int(row["is_active"]) or not valid_pw:
            new_failures = prior_failures + 1
            lockout_until_str: str | None = None
            account_locked_now = False
            if new_failures >= settings.auth_max_failed_attempts:
                lockout_until_str = (
                    now_dt + timedelta(minutes=settings.auth_lockout_minutes)
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
                account_locked_now = True

            with db_session() as conn:
                conn.execute(
                    "UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                    (new_failures, lockout_until_str, now_str, row["id"]),
                )

            self.audit.record_security_event(
                event_code="AUTH_LOGIN_FAILED",
                actor=row["email"],
                actor_id=row["id"],
                outcome="Failed",
                risk_tier="Medium",
                correlation_id=correlation_id,
                details=f"Failed login attempt ({'inactive account' if not int(row['is_active']) else 'invalid credentials'})",
                metadata={"reason": "INVALID_CREDENTIALS", "attempt": new_failures, "ip_address": ip_address},
            )
            if account_locked_now:
                self.audit.record_security_event(
                    event_code="AUTH_ACCOUNT_LOCKED",
                    actor=row["email"],
                    actor_id=row["id"],
                    target_id=row["id"],
                    outcome="Blocked",
                    risk_tier="High",
                    correlation_id=correlation_id,
                    details=f"Temporarily locked account for {settings.auth_lockout_minutes} minutes after {new_failures} failed attempts",
                    metadata={"failed_attempts": new_failures, "ip_address": ip_address},
                )
            raise HTTPException(status_code=401, detail="Invalid email or password")

        updated_hash = hash_password(password, enforce_policy=False) if needs_rehash else row["password_hash"]
        with db_session() as conn:
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    last_login_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (updated_hash, now_str, now_str, row["id"]),
            )
            fresh_row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()

        session_info, access_token, raw_refresh_token, expires_in = session_service.create_session(
            user_id=fresh_row["id"],
            ip_address=ip_address,
            user_agent=user_agent,
        )

        self.audit.record_security_event(
            event_code="AUTH_LOGIN_SUCCESS",
            actor=fresh_row["email"],
            actor_id=fresh_row["id"],
            target_id=session_info["id"],
            outcome="Success",
            risk_tier="Low",
            correlation_id=correlation_id,
            details=f"Authenticated user {fresh_row['email']} ({fresh_row['role']})",
            metadata={"session_id": session_info["id"], "role": fresh_row["role"], "ip_address": ip_address},
        )

        return {
            "access_token": access_token,
            "token_type": "bearer",
            "expires_in": expires_in,
            "raw_refresh_token": raw_refresh_token,
            "session": session_info,
            "user": _public_user_dict(fresh_row),
        }

    def change_password(
        self,
        *,
        user_id: str,
        current_password: str,
        new_password: str,
        current_session_id: str | None,
    ) -> dict[str, Any]:
        now_str = utc_iso()
        with db_session() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row or not int(row["is_active"]):
                raise HTTPException(status_code=404, detail="User not found")

            valid_pw, _ = verify_and_check_rehash(current_password, row["password_hash"])
            if not valid_pw:
                self.audit.record_security_event(
                    event_code="AUTH_LOGIN_FAILED",
                    actor=row["email"],
                    actor_id=row["id"],
                    outcome="Failed",
                    risk_tier="Medium",
                    details="Current password verification failed during password change",
                )
                raise HTTPException(status_code=401, detail="Current password is incorrect")

            if new_password == current_password:
                raise HTTPException(status_code=400, detail="New password must differ from current password.")

            try:
                new_hash = hash_password(new_password, email=row["email"], full_name=row["full_name"])
            except PasswordValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            conn.execute(
                """
                UPDATE users
                SET password_hash = ?,
                    must_change_password = 0,
                    password_changed_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_hash, now_str, now_str, user_id),
            )
            fresh_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        # Revoke all other active sessions cleanly while keeping the current active session authenticated
        revoked_others = session_service.revoke_all_user_sessions(
            user_id=user_id,
            reason="password_changed",
            actor_email=fresh_row["email"],
            actor_id=user_id,
            exclude_session_id=current_session_id,
        )

        self.audit.record_security_event(
            event_code="AUTH_PASSWORD_CHANGED",
            actor=fresh_row["email"],
            actor_id=user_id,
            target_id=user_id,
            outcome="Success",
            risk_tier="High",
            details=f"Password updated for {fresh_row['email']}; revoked {revoked_others} other session(s)",
            metadata={"revoked_other_sessions": revoked_others},
        )
        email_service.send_password_changed_notification(
            to_email=fresh_row["email"],
            full_name=fresh_row["full_name"],
        )
        return _public_user_dict(fresh_row)

    def _issue_reset_token(self, conn, *, user_id: str) -> str:
        raw_token = secrets.token_urlsafe(36)
        token_hash = sha256_token(raw_token)
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        exp_str = (now_dt + timedelta(minutes=settings.auth_password_reset_minutes)).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        # Invalidate previous unused reset tokens for the same user
        conn.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now_str, user_id),
        )
        conn.execute(
            """
            INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
            VALUES (?, ?, ?, ?, NULL, ?)
            """,
            (str(uuid.uuid4()), user_id, token_hash, exp_str, now_str),
        )
        return raw_token

    def request_password_reset(self, *, email: str, ip_address: str | None) -> dict[str, Any]:
        if not email_service.is_configured:
            raise HTTPException(
                status_code=503,
                detail="Automated password reset is unavailable because email delivery is not configured. Contact an administrator for assistance.",
            )

        norm_email = (email or "").strip().lower()
        raw_token: str | None = None
        target_row: dict[str, Any] | None = None

        with db_session() as conn:
            row = conn.execute(
                "SELECT id, full_name, email, is_active FROM users WHERE email = ? COLLATE NOCASE",
                (norm_email,),
            ).fetchone()
            if row and int(row["is_active"]):
                target_row = dict(row)
                raw_token = self._issue_reset_token(conn, user_id=row["id"])

        if target_row and raw_token:
            email_service.send_password_reset_email(
                to_email=target_row["email"],
                full_name=target_row["full_name"],
                raw_reset_token=raw_token,
                expires_minutes=settings.auth_password_reset_minutes,
            )
            self.audit.record_security_event(
                event_code="AUTH_PASSWORD_RESET_REQUESTED",
                actor=target_row["email"],
                actor_id=target_row["id"],
                target_id=target_row["id"],
                outcome="Success",
                risk_tier="Medium",
                details=f"Issued single-use password reset token via email delivery for {target_row['email']}",
                metadata={"ip_address": ip_address},
            )
        else:
            self.audit.record_security_event(
                event_code="AUTH_PASSWORD_RESET_REQUESTED",
                actor=norm_email or "anonymous",
                outcome="Blocked",
                risk_tier="Low",
                details="Password reset requested for unknown or inactive account (generic response returned)",
                metadata={"ip_address": ip_address},
            )

        return {
            "ok": True,
            "message": "If an active account matches that email address, password reset instructions have been sent.",
        }

    def complete_password_reset(self, *, raw_token: str, new_password: str, ip_address: str | None) -> dict[str, Any]:
        if not raw_token or not new_password:
            raise HTTPException(status_code=400, detail="Reset token and new password are required.")

        token_hash = sha256_token(raw_token.strip())
        now_dt = datetime.now(timezone.utc)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")

        user_id: str | None = None
        user_email: str = ""
        user_name: str = ""

        with db_session() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            rec = conn.execute(
                """
                SELECT t.*, u.email, u.full_name, u.is_active
                FROM password_reset_tokens t
                JOIN users u ON u.id = t.user_id
                WHERE t.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
            if not rec or rec["used_at"] is not None:
                raise HTTPException(status_code=400, detail="Invalid or already used password reset token.")
            exp_dt = _parse_utc(rec["expires_at"])
            if not exp_dt or exp_dt <= now_dt:
                raise HTTPException(status_code=400, detail="Password reset token has expired.")
            if not int(rec["is_active"]):
                raise HTTPException(status_code=403, detail="Account is inactive.")

            try:
                new_hash = hash_password(new_password, email=rec["email"], full_name=rec["full_name"])
            except PasswordValidationError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            # Consume single-use token atomically and update password + clear lockout
            cur = conn.execute(
                "UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
                (now_str, rec["id"]),
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=400, detail="Password reset token has already been used.")

            conn.execute(
                """
                UPDATE users
                SET password_hash = ?,
                    must_change_password = 0,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    password_changed_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (new_hash, now_str, now_str, rec["user_id"]),
            )
            user_id = rec["user_id"]
            user_email = rec["email"]
            user_name = rec["full_name"]

        assert user_id is not None
        session_service.revoke_all_user_sessions(
            user_id=user_id,
            reason="password_reset",
            actor_email=user_email,
            actor_id=user_id,
        )
        self.audit.record_security_event(
            event_code="AUTH_PASSWORD_RESET_COMPLETED",
            actor=user_email,
            actor_id=user_id,
            target_id=user_id,
            outcome="Success",
            risk_tier="High",
            details=f"Completed password reset for {user_email}; revoked all active sessions",
            metadata={"ip_address": ip_address},
        )
        email_service.send_password_changed_notification(to_email=user_email, full_name=user_name)
        return {"ok": True, "message": "Password has been reset successfully. Please sign in again."}

    def initiate_admin_password_reset(
        self,
        *,
        target_user_id: str,
        temporary_password: str | None,
        admin_email: str,
        admin_id: str,
    ) -> dict[str, Any]:
        """Admin-assisted reset: emails reset link if SMTP is configured, otherwise sets a one-time forced-change password."""
        now_str = utc_iso()
        with db_session() as conn:
            target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
            if not target:
                raise HTTPException(status_code=404, detail="User not found")
            if not int(target["is_active"]):
                raise HTTPException(status_code=409, detail="Cannot reset password for a deactivated user. Activate the user first.")

            if email_service.is_configured and not temporary_password:
                raw_token = self._issue_reset_token(conn, user_id=target["id"])
                target_dict = dict(target)
                delivery_mode = "email"
                temp_pw_out: str | None = None
            else:
                temp_pw = temporary_password if temporary_password else f"Aegis-{secrets.token_urlsafe(15)}"
                try:
                    validate_password_policy(temp_pw, email=target["email"], full_name=target["full_name"])
                    new_hash = hash_password(temp_pw, enforce_policy=False)
                except PasswordValidationError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                conn.execute(
                    """
                    UPDATE users
                    SET password_hash = ?,
                        must_change_password = 1,
                        failed_login_attempts = 0,
                        locked_until = NULL,
                        password_changed_at = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (new_hash, now_str, now_str, target["id"]),
                )
                target_dict = dict(target)
                raw_token = None
                delivery_mode = "admin_temporary_password"
                temp_pw_out = temp_pw

        if delivery_mode == "email" and raw_token:
            email_service.send_password_reset_email(
                to_email=target_dict["email"],
                full_name=target_dict["full_name"],
                raw_reset_token=raw_token,
                expires_minutes=settings.auth_password_reset_minutes,
            )
            self.audit.record_security_event(
                event_code="AUTH_PASSWORD_RESET_REQUESTED",
                actor=admin_email,
                actor_id=admin_id,
                target_id=target_dict["id"],
                outcome="Success",
                risk_tier="High",
                details=f"Admin {admin_email} initiated email password reset for {target_dict['email']}",
                metadata={"delivery_method": "email"},
            )
            return {
                "ok": True,
                "delivery_method": "email",
                "email_sent": True,
                "must_change_password": bool(target_dict["must_change_password"]),
                "message": f"Password reset email sent to {target_dict['email']}.",
            }

        session_service.revoke_all_user_sessions(
            user_id=target_dict["id"],
            reason="admin_password_reset",
            actor_email=admin_email,
            actor_id=admin_id,
        )
        self.audit.record_security_event(
            event_code="AUTH_PASSWORD_RESET_REQUESTED",
            actor=admin_email,
            actor_id=admin_id,
            target_id=target_dict["id"],
            outcome="Success",
            risk_tier="High",
            details=f"Admin {admin_email} issued a one-time temporary password (must_change_password=true) for {target_dict['email']}",
            metadata={"delivery_method": "admin_temporary_password"},
        )
        return {
            "ok": True,
            "delivery_method": "admin_temporary_password",
            "email_sent": False,
            "must_change_password": True,
            "temporary_password": temp_pw_out,
            "message": "Email delivery is not configured. Share this one-time temporary password out-of-band; the user must change it immediately upon login.",
        }


auth_service = AuthService()
