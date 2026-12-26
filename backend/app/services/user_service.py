import re
import sqlite3
from typing import Any
import uuid

from fastapi import HTTPException

from backend.app.db.database import db_session, immediate_tx
from backend.app.services.audit import AuditService, utc_iso
from backend.app.services.password_service import PasswordValidationError, hash_password
from backend.app.services.session_service import session_service


SUPPORTED_ROLES = ("ADMIN", "OPERATOR", "ANALYST", "VIEWER")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$")


def normalize_email(email: str) -> str:
    norm = (email or "").strip().lower()
    if not norm or len(norm) > 254 or not _EMAIL_RE.match(norm):
        raise ValueError("Please provide a valid email address.")
    return norm


def normalize_role(role: str) -> str:
    norm = (role or "").strip().upper()
    if norm not in SUPPORTED_ROLES:
        raise ValueError(f"Role must be one of: {', '.join(SUPPORTED_ROLES)}")
    return norm


def _public_user_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    d = dict(row)
    return {
        "id": d["id"],
        "full_name": d["full_name"],
        "email": d["email"],
        "role": d["role"],
        "is_active": bool(d["is_active"]),
        "must_change_password": bool(d["must_change_password"]),
        "locked_until": d.get("locked_until"),
        "last_login_at": d.get("last_login_at"),
        "password_changed_at": d["password_changed_at"],
        "created_at": d["created_at"],
        "updated_at": d["updated_at"],
        "created_by": d.get("created_by"),
    }


class UserService:
    """Administrator-controlled user lifecycle and profile operations."""

    def __init__(self) -> None:
        self.audit = AuditService()

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with db_session() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return _public_user_dict(row) if row else None

    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        norm = email.strip().lower()
        with db_session() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (norm,)).fetchone()
        return _public_user_dict(row) if row else None

    def list_users(
        self,
        *,
        q: str = "",
        role: str = "all",
        status: str = "all",
        page: int = 1,
        per_page: int = 10,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []

        if q.strip():
            term = f"%{q.strip().lower()}%"
            clauses.append("(LOWER(full_name) LIKE ? OR LOWER(email) LIKE ? OR LOWER(id) LIKE ?)")
            params.extend([term, term, term])

        if role and role.lower() != "all":
            clauses.append("role = ?")
            params.append(role.strip().upper())

        if status and status.lower() != "all":
            if status.lower() == "active":
                clauses.append("is_active = 1")
            elif status.lower() == "inactive":
                clauses.append("is_active = 0")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_page = max(1, page)
        safe_per_page = max(1, min(100, per_page))
        offset = (safe_page - 1) * safe_per_page

        with db_session() as conn:
            total = int(conn.execute(f"SELECT COUNT(*) FROM users {where_sql}", params).fetchone()[0])
            rows = conn.execute(
                f"SELECT * FROM users {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                [*params, safe_per_page, offset],
            ).fetchall()
            stats_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_users,
                    COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active_users,
                    COALESCE(SUM(CASE WHEN is_active = 0 THEN 1 ELSE 0 END), 0) AS inactive_users
                FROM users
                """
            ).fetchone()

        return {
            "total": total,
            "page": safe_page,
            "per_page": safe_per_page,
            "stats": {
                "total": int(stats_row["total_users"]),
                "active": int(stats_row["active_users"]),
                "inactive": int(stats_row["inactive_users"]),
            },
            "items": [_public_user_dict(r) for r in rows],
        }

    def create_user(
        self,
        *,
        full_name: str,
        email: str,
        password: str,
        role: str,
        is_active: bool = True,
        must_change_password: bool = False,
        created_by: str = "system_cli",
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        clean_name = (full_name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 120:
            raise HTTPException(status_code=400, detail="Full name must be between 2 and 120 characters.")

        try:
            norm_email = normalize_email(email)
            norm_role = normalize_role(role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        try:
            pw_hash = hash_password(password, email=norm_email, full_name=clean_name)
        except PasswordValidationError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

        user_id = str(uuid.uuid4())
        now_str = utc_iso()

        with db_session() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
                (norm_email,),
            ).fetchone()
            if existing:
                raise HTTPException(status_code=409, detail="An account with that email already exists.")

            conn.execute(
                """
                INSERT INTO users (
                    id, full_name, email, password_hash, role, is_active,
                    must_change_password, failed_login_attempts, locked_until,
                    last_login_at, password_changed_at, created_at, updated_at, created_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    clean_name,
                    norm_email,
                    pw_hash,
                    norm_role,
                    1 if is_active else 0,
                    1 if must_change_password else 0,
                    now_str,
                    now_str,
                    now_str,
                    created_by,
                ),
            )
            created_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        self.audit.record_security_event(
            event_code="USER_CREATED",
            actor=created_by,
            actor_id=actor_id,
            target_id=user_id,
            outcome="Success",
            risk_tier="High",
            details=f"Provisioned {norm_role} account for {norm_email}",
            metadata={"target_email": norm_email, "role": norm_role, "is_active": is_active},
        )
        return _public_user_dict(created_row)

    def _assert_not_last_active_admin(self, conn: sqlite3.Connection, target_row: sqlite3.Row) -> None:
        if target_row["role"] == "ADMIN" and int(target_row["is_active"]) == 1:
            active_admins = int(
                conn.execute("SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND is_active = 1").fetchone()[0]
            )
            if active_admins <= 1:
                raise HTTPException(
                    status_code=409,
                    detail="Cannot deactivate or demote the last active administrator.",
                )

    def update_user(
        self,
        *,
        user_id: str,
        full_name: str | None = None,
        email: str | None = None,
        role: str | None = None,
        is_active: bool | None = None,
        must_change_password: bool | None = None,
        actor_email: str,
        actor_id: str,
    ) -> dict[str, Any]:
        now_str = utc_iso()
        role_changed_from: str | None = None
        role_changed_to: str | None = None
        email_changed = False
        deactivated = False
        activated = False
        revoked_count = 0

        with immediate_tx() as conn:
            target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not target:
                raise HTTPException(status_code=404, detail="User not found")

            new_name = target["full_name"]
            if full_name is not None:
                clean_name = full_name.strip()
                if len(clean_name) < 2 or len(clean_name) > 120:
                    raise HTTPException(status_code=400, detail="Full name must be between 2 and 120 characters.")
                new_name = clean_name

            new_email = target["email"]
            if email is not None:
                try:
                    norm_email = normalize_email(email)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                if norm_email != target["email"].lower():
                    dup = conn.execute(
                        "SELECT id FROM users WHERE email = ? COLLATE NOCASE AND id != ?",
                        (norm_email, user_id),
                    ).fetchone()
                    if dup:
                        raise HTTPException(status_code=409, detail="Email is already registered to another user.")
                    email_changed = True
                new_email = norm_email

            new_role = target["role"]
            if role is not None:
                try:
                    norm_role = normalize_role(role)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                if norm_role != target["role"]:
                    if target["role"] == "ADMIN" and norm_role != "ADMIN":
                        self._assert_not_last_active_admin(conn, target)
                    role_changed_from = target["role"]
                    role_changed_to = norm_role
                    new_role = norm_role

            new_active = int(target["is_active"])
            if is_active is not None:
                want_active = 1 if is_active else 0
                if want_active == 0 and int(target["is_active"]) == 1:
                    self._assert_not_last_active_admin(conn, target)
                    deactivated = True
                elif want_active == 1 and int(target["is_active"]) == 0:
                    activated = True
                new_active = want_active

            new_must_change = (
                int(target["must_change_password"])
                if must_change_password is None
                else (1 if must_change_password else 0)
            )

            # Clear lockout automatically if admin activates user
            locked_until = None if activated else target["locked_until"]
            failed_attempts = 0 if activated else int(target["failed_login_attempts"])

            conn.execute(
                """
                UPDATE users
                SET full_name = ?, email = ?, role = ?, is_active = ?,
                    must_change_password = ?, failed_login_attempts = ?, locked_until = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    new_name,
                    new_email,
                    new_role,
                    new_active,
                    new_must_change,
                    failed_attempts,
                    locked_until,
                    now_str,
                    user_id,
                ),
            )
            if email_changed:
                conn.execute(
                    "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
                    (now_str, user_id),
                )
            if deactivated:
                revoked_count = session_service.revoke_all_user_sessions_in_tx(
                    conn,
                    user_id=user_id,
                    reason="account_deactivated",
                    now_str=now_str,
                )
            updated_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        if deactivated:
            session_service.record_sessions_revoked_audit(
                user_id=user_id,
                count=revoked_count,
                reason="account_deactivated",
                actor_email=actor_email,
                actor_id=actor_id,
            )
            self.audit.record_security_event(
                event_code="USER_DEACTIVATED",
                actor=actor_email,
                actor_id=actor_id,
                target_id=user_id,
                outcome="Success",
                risk_tier="High",
                details=f"Deactivated user account {updated_row['email']}",
            )
        if activated:
            self.audit.record_security_event(
                event_code="USER_ACTIVATED",
                actor=actor_email,
                actor_id=actor_id,
                target_id=user_id,
                outcome="Success",
                risk_tier="Medium",
                details=f"Activated user account {updated_row['email']}",
            )
        if role_changed_to is not None:
            self.audit.record_security_event(
                event_code="USER_ROLE_CHANGED",
                actor=actor_email,
                actor_id=actor_id,
                target_id=user_id,
                outcome="Success",
                risk_tier="High",
                details=f"Changed role for {updated_row['email']} from {role_changed_from} to {role_changed_to}",
                metadata={"from_role": role_changed_from, "to_role": role_changed_to},
            )
        if not (deactivated or activated or role_changed_to):
            self.audit.record_security_event(
                event_code="USER_UPDATED",
                actor=actor_email,
                actor_id=actor_id,
                target_id=user_id,
                outcome="Success",
                risk_tier="Medium",
                details=f"Updated user profile for {updated_row['email']}",
            )

        return _public_user_dict(updated_row)

    def update_own_profile(self, *, user_id: str, full_name: str) -> dict[str, Any]:
        clean_name = (full_name or "").strip()
        if len(clean_name) < 2 or len(clean_name) > 120:
            raise HTTPException(status_code=400, detail="Full name must be between 2 and 120 characters.")
        now_str = utc_iso()
        with db_session() as conn:
            target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not target:
                raise HTTPException(status_code=404, detail="User not found")
            conn.execute(
                "UPDATE users SET full_name = ?, updated_at = ? WHERE id = ?",
                (clean_name, now_str, user_id),
            )
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        self.audit.record_security_event(
            event_code="USER_UPDATED",
            actor=updated["email"],
            actor_id=user_id,
            target_id=user_id,
            outcome="Success",
            risk_tier="Low",
            details=f"User {updated['email']} updated own profile name",
        )
        return _public_user_dict(updated)


user_service = UserService()
