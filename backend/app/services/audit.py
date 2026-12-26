import json
from datetime import datetime, timezone
from typing import Any

from backend.app.db.database import compute_event_hash, db_session, get_connection


_SENSITIVE_AUDIT_KEYS = {
    "password",
    "current_password",
    "new_password",
    "confirm_password",
    "temporary_password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "refresh_token_hash",
    "reset_token",
    "token_hash",
    "authorization",
    "cookie",
    "api_key",
    "secret",
    "webhook_secret",
}


def utc_hms() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S UTC")


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _sanitize_payload(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if str(k).strip().lower() in _SENSITIVE_AUDIT_KEYS:
                continue
            cleaned[k] = _sanitize_payload(v)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_payload(item) for item in value]
    return value


class AuditService:
    """Append-only cryptographic hash-chained audit trail."""

    def record_event(
        self,
        incident_id: str,
        agent: str,
        event_type: str,
        risk_tier: str,
        details: str,
        actor: str,
        result: str,
        payload: dict[str, Any],
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        ts = timestamp_utc or utc_hms()
        sanitized_payload = _sanitize_payload(dict(payload))

        conn = get_connection()
        prev_isolation = conn.isolation_level
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE;")
            last = conn.execute(
                "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["event_hash"] if last else ("0" * 64)
            next_num = 98403 + (last["seq"] if last else 0)
            event_id = f"evt_{next_num}"
            sanitized_payload["event_id"] = event_id
            payload_str = json.dumps(sanitized_payload, indent=2)

            event_hash = compute_event_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                timestamp_utc=ts,
                incident_id=incident_id,
                agent=agent,
                event_type=event_type,
                details=details,
                actor=actor,
                result=result,
                payload_json=payload_str,
            )

            conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp_utc, incident_id, agent, event_type,
                    risk_tier, details, actor, result, payload_json, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    ts,
                    incident_id,
                    agent,
                    event_type,
                    risk_tier,
                    details,
                    actor,
                    result,
                    payload_str,
                    prev_hash,
                    event_hash,
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.isolation_level = prev_isolation
            conn.close()

        return {
            "event_id": event_id,
            "timestamp_utc": ts,
            "incident_id": incident_id,
            "agent": agent,
            "event_type": event_type,
            "risk_tier": risk_tier,
            "details": details,
            "actor": actor,
            "result": result,
            "payload": sanitized_payload,
            "prev_hash": prev_hash,
            "event_hash": event_hash,
        }

    def record_security_event(
        self,
        *,
        event_code: str,
        actor: str,
        outcome: str,
        details: str,
        risk_tier: str = "Medium",
        actor_id: str | None = None,
        target_id: str | None = None,
        correlation_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an authentication or RBAC security event without storing secrets."""
        payload = {
            "event_code": event_code,
            "actor_id": actor_id,
            "target_id": target_id,
            "correlation_id": correlation_id,
            "outcome": outcome,
            "timestamp_iso": utc_iso(),
        }
        if metadata:
            payload.update(_sanitize_payload(metadata))
        return self.record_event(
            incident_id="SECURITY",
            agent="Orchestrator",
            event_type="Decision",
            risk_tier=risk_tier,
            details=f"[{event_code}] {details}",
            actor=actor or "anonymous",
            result=outcome if outcome in ("Success", "Blocked", "Failed") else "Success",
            payload=payload,
        )

    def verify_chain(self) -> dict[str, Any]:
        with db_session() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq ASC"
            ).fetchall()

        expected_prev = "0" * 64
        head_hash = expected_prev
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return {
                    "verified": False,
                    "total_events": len(rows),
                    "broken_at_event": row["event_id"],
                    "head_sha256": head_hash,
                }
            recomputed = compute_event_hash(
                prev_hash=row["prev_hash"],
                event_id=row["event_id"],
                timestamp_utc=row["timestamp_utc"],
                incident_id=row["incident_id"],
                agent=row["agent"],
                event_type=row["event_type"],
                details=row["details"],
                actor=row["actor"],
                result=row["result"],
                payload_json=row["payload_json"],
            )
            if recomputed != row["event_hash"]:
                return {
                    "verified": False,
                    "total_events": len(rows),
                    "broken_at_event": row["event_id"],
                    "head_sha256": head_hash,
                }
            expected_prev = row["event_hash"]
            head_hash = row["event_hash"]

        short_head = f"{head_hash[:4]}…{head_hash[-4:]}" if len(head_hash) >= 8 else head_hash
        return {
            "verified": True,
            "total_events": len(rows),
            "head_sha256": head_hash,
            "head_sha256_short": short_head,
        }
