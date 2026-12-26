"""Repository layer for persisted agent_executions records."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any

from agents.core.contracts import sanitize_payload
from agents.core.enums import ExecutionStatus, validate_status_transition
from agents.core.exceptions import (
    AgentExecutionConflictError,
    InvalidStateTransitionError,
)
from backend.app.db.database import db_session, immediate_tx


def _format_utc_iso(value: datetime | None = None) -> str:
    dt = (value or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    raw_input = data.pop("input_data", None)
    raw_output = data.pop("output_data", None)
    data["input_data"] = json.loads(raw_input) if raw_input else {}
    data["output_data"] = json.loads(raw_output) if raw_output else None
    return data


class DuplicateExecutionError(Exception):
    """Raised internally when a scoped idempotency key already exists."""

    def __init__(self, existing_record: dict[str, Any]) -> None:
        super().__init__("Duplicate agent execution request for idempotency key.")
        self.existing_record = existing_record


class AgentExecutionRepository:
    """Data access object for agent_executions using existing SQLite helpers."""

    def incident_exists(self, incident_id: str) -> bool:
        with db_session() as conn:
            row = conn.execute(
                "SELECT 1 FROM incidents WHERE id = ? LIMIT 1",
                (incident_id,),
            ).fetchone()
        return row is not None

    def get_incident_by_id(self, incident_id: str) -> dict[str, Any] | None:
        """Read-only lookup returning authoritative incident fields from SQLite."""
        with db_session() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE id = ? LIMIT 1",
                (incident_id,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def get_by_id(self, execution_id: str) -> dict[str, Any] | None:
        with db_session() as conn:
            row = conn.execute(
                "SELECT * FROM agent_executions WHERE id = ?",
                (execution_id,),
            ).fetchone()
        return _row_to_dict(row) if row else None

    def find_by_idempotency_key(
        self,
        *,
        agent_id: str,
        incident_id: str,
        idempotency_key: str,
    ) -> dict[str, Any] | None:
        with db_session() as conn:
            row = conn.execute(
                """
                SELECT * FROM agent_executions
                WHERE agent_id = ? AND incident_id = ? AND idempotency_key = ?
                LIMIT 1
                """,
                (agent_id, incident_id, idempotency_key),
            ).fetchone()
        return _row_to_dict(row) if row else None

    def create_pending(
        self,
        *,
        execution_id: str,
        agent_id: str,
        agent_version: str,
        incident_id: str,
        request_id: str,
        correlation_id: str,
        idempotency_key: str | None,
        requested_by: str,
        requested_by_id: str,
        requested_by_role: str,
        input_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Atomically insert a PENDING execution record with scoped idempotency protection."""
        now_iso = _format_utc_iso()
        sanitized_input = sanitize_payload(input_data)
        input_json = json.dumps(sanitized_input, separators=(",", ":"))
        norm_key = idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None

        with immediate_tx() as conn:
            if norm_key is not None:
                existing = conn.execute(
                    """
                    SELECT * FROM agent_executions
                    WHERE agent_id = ? AND incident_id = ? AND idempotency_key = ?
                    LIMIT 1
                    """,
                    (agent_id, incident_id, norm_key),
                ).fetchone()
                if existing:
                    raise DuplicateExecutionError(_row_to_dict(existing))

            try:
                conn.execute(
                    """
                    INSERT INTO agent_executions (
                        id, agent_id, agent_version, incident_id, request_id, correlation_id,
                        idempotency_key, status, requested_by, requested_by_id, requested_by_role,
                        input_data, output_data, error_code, error_message,
                        started_at, completed_at, duration_ms, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, ?, ?)
                    """,
                    (
                        execution_id,
                        agent_id,
                        agent_version,
                        incident_id,
                        request_id,
                        correlation_id,
                        norm_key,
                        ExecutionStatus.PENDING.value,
                        requested_by,
                        requested_by_id,
                        requested_by_role,
                        input_json,
                        now_iso,
                        now_iso,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                if norm_key is not None:
                    existing = conn.execute(
                        """
                        SELECT * FROM agent_executions
                        WHERE agent_id = ? AND incident_id = ? AND idempotency_key = ?
                        LIMIT 1
                        """,
                        (agent_id, incident_id, norm_key),
                    ).fetchone()
                    if existing:
                        raise DuplicateExecutionError(_row_to_dict(existing)) from exc
                raise

            created = conn.execute(
                "SELECT * FROM agent_executions WHERE id = ?",
                (execution_id,),
            ).fetchone()
        assert created is not None
        return _row_to_dict(created)

    def transition_status(
        self,
        *,
        execution_id: str,
        expected_status: ExecutionStatus,
        new_status: ExecutionStatus,
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
        duration_ms: int | None = None,
        output_data: dict[str, Any] | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        """Atomically transition execution state, rejecting invalid or conflicting updates."""
        validate_status_transition(expected_status, new_status)
        now_iso = _format_utc_iso()
        updates = ["status = ?", "updated_at = ?"]
        params: list[Any] = [new_status.value, now_iso]

        if started_at is not None:
            updates.append("started_at = ?")
            params.append(_format_utc_iso(started_at))
        if completed_at is not None:
            updates.append("completed_at = ?")
            params.append(_format_utc_iso(completed_at))
        if duration_ms is not None:
            updates.append("duration_ms = ?")
            params.append(max(0, int(duration_ms)))
        if output_data is not None:
            updates.append("output_data = ?")
            params.append(json.dumps(sanitize_payload(output_data), separators=(",", ":")))
        if error_code is not None:
            updates.append("error_code = ?")
            params.append(error_code[:80])
        if error_message is not None:
            updates.append("error_message = ?")
            params.append(error_message[:500])

        params.extend([execution_id, expected_status.value])

        with immediate_tx() as conn:
            cur = conn.execute(
                f"UPDATE agent_executions SET {', '.join(updates)} WHERE id = ? AND status = ?",
                params,
            )
            if cur.rowcount != 1:
                row = conn.execute(
                    "SELECT status FROM agent_executions WHERE id = ?",
                    (execution_id,),
                ).fetchone()
                if not row:
                    raise AgentExecutionConflictError(
                        f"Execution '{execution_id}' no longer exists."
                    )
                actual = row["status"]
                try:
                    validate_status_transition(actual, new_status)
                except InvalidStateTransitionError:
                    raise
                raise AgentExecutionConflictError(
                    f"Concurrent state update detected for execution '{execution_id}' (actual status: {actual})."
                )
            updated = conn.execute(
                "SELECT * FROM agent_executions WHERE id = ?",
                (execution_id,),
            ).fetchone()
        assert updated is not None
        return _row_to_dict(updated)

    def list_executions(
        self,
        *,
        agent_id: str | None = None,
        incident_id: str | None = None,
        status: str | None = None,
        correlation_id: str | None = None,
        page: int = 1,
        per_page: int = 20,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id and agent_id.strip():
            clauses.append("agent_id = ?")
            params.append(agent_id.strip())
        if incident_id and incident_id.strip():
            clauses.append("incident_id = ?")
            params.append(incident_id.strip())
        if status and status.strip():
            clauses.append("UPPER(status) = ?")
            params.append(status.strip().upper())
        if correlation_id and correlation_id.strip():
            clauses.append("correlation_id = ?")
            params.append(correlation_id.strip())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_page = max(1, int(page))
        safe_per_page = min(100, max(1, int(per_page)))
        offset = (safe_page - 1) * safe_per_page

        with db_session() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM agent_executions {where_sql}",
                    params,
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM agent_executions {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                [*params, safe_per_page, offset],
            ).fetchall()

        return {
            "total": total,
            "page": safe_page,
            "per_page": safe_per_page,
            "items": [_row_to_dict(r) for r in rows],
        }


def sanitize_execution_for_role(record: dict[str, Any], role: str) -> dict[str, Any]:
    """Return a role-appropriate representation of an execution record.

    VIEWER users receive execution status and safe metadata without raw
    input/output payloads or requester email addresses.
    """
    if role.strip().upper() != "VIEWER":
        return dict(record)

    output_data = record.get("output_data")
    safe_output_summary: dict[str, Any] | None = None
    if isinstance(output_data, dict):
        safe_output_summary = {
            "schema_version": output_data.get("schema_version"),
            "status": output_data.get("status"),
            "confidence": output_data.get("confidence"),
            "warnings": output_data.get("warnings", []),
            "error": output_data.get("error"),
        }

    return {
        "id": record.get("id"),
        "agent_id": record.get("agent_id"),
        "agent_version": record.get("agent_version"),
        "incident_id": record.get("incident_id"),
        "request_id": record.get("request_id"),
        "correlation_id": record.get("correlation_id"),
        "status": record.get("status"),
        "error_code": record.get("error_code"),
        "error_message": record.get("error_message"),
        "started_at": record.get("started_at"),
        "completed_at": record.get("completed_at"),
        "duration_ms": record.get("duration_ms"),
        "created_at": record.get("created_at"),
        "updated_at": record.get("updated_at"),
        "input_data": None,
        "output_data": safe_output_summary,
        "sanitized": True,
    }
