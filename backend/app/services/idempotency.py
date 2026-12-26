from contextlib import contextmanager
from dataclasses import dataclass
import sqlite3
import threading
import time
from typing import Any, Iterator
import uuid

from backend.app.db.database import get_connection
from backend.app.services.audit import utc_iso


DEFAULT_RESERVATION_LEASE_SECONDS = 120.0
DEFAULT_WAIT_TIMEOUT_SECONDS = 30.0
DEFAULT_WAIT_POLL_INTERVAL_SECONDS = 0.025


@dataclass(frozen=True)
class ClaimResult:
    state: str  # "claimed" | "existing" | "in_progress"
    owner_token: str | None = None
    incident: dict[str, Any] | None = None
    delivery: dict[str, Any] | None = None


class StaleReservationError(RuntimeError):
    """Raised when a worker attempts to persist or complete after losing reservation ownership."""

    def __init__(self, fingerprint: str, existing_incident_id: str | None = None) -> None:
        super().__init__(f"Lost idempotency reservation ownership for fingerprint '{fingerprint}'")
        self.fingerprint = fingerprint
        self.existing_incident_id = existing_incident_id


@contextmanager
def immediate_tx() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    prev_isolation = conn.isolation_level
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE;")
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.isolation_level = prev_isolation
        conn.close()


_immediate_tx = immediate_tx


def _lookup_incident_by_fingerprint(conn: sqlite3.Connection, fingerprint: str) -> dict[str, Any] | None:
    row = conn.execute(
        """
        SELECT id, status, service FROM incidents
        WHERE alert_fingerprint = ?
        ORDER BY opened_at DESC, rowid DESC
        LIMIT 1
        """,
        (fingerprint,),
    ).fetchone()
    if not row:
        return None
    return {
        "incident_id": row["id"],
        "status": row["status"],
        "service": row["service"],
    }


def _record_recovered_incident_reservation(
    conn: sqlite3.Connection,
    *,
    fingerprint: str,
    source: str,
    incident_id: str,
    now_iso: str,
    now_ts: float,
    owner_token: str | None = None,
) -> bool:
    """Record a completed reservation for an already-persisted incident without overwriting an active owner."""
    if owner_token:
        cur = conn.execute(
            """
            UPDATE ingestion_idempotency
            SET status = 'completed', incident_id = ?, lease_expires_at = 0, updated_at = ?
            WHERE fingerprint = ? AND owner_token = ? AND status = 'processing'
            """,
            (incident_id, now_iso, fingerprint, owner_token),
        )
        return cur.rowcount == 1

    conn.execute(
        """
        INSERT OR IGNORE INTO ingestion_idempotency (
            fingerprint, owner_token, source, status, incident_id, lease_expires_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'completed', ?, 0, ?, ?)
        """,
        (fingerprint, str(uuid.uuid4()), source, incident_id, now_iso, now_iso),
    )
    cur = conn.execute(
        """
        UPDATE ingestion_idempotency
        SET status = 'completed', incident_id = ?, lease_expires_at = 0, updated_at = ?
        WHERE fingerprint = ?
          AND (
              (status = 'completed' AND (incident_id IS NULL OR incident_id = ''))
              OR (status = 'processing' AND lease_expires_at <= ?)
          )
        """,
        (incident_id, now_iso, fingerprint, now_ts),
    )
    return cur.rowcount == 1


def assert_reservation_owner(*, fingerprint: str, owner_token: str) -> None:
    """Fast-fail before running side effects if the caller no longer owns the active reservation."""
    with _immediate_tx() as conn:
        row = conn.execute(
            "SELECT owner_token, status, incident_id FROM ingestion_idempotency WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        if not row or row["status"] != "processing" or row["owner_token"] != owner_token:
            raise StaleReservationError(
                fingerprint=fingerprint,
                existing_incident_id=row["incident_id"] if row else None,
            )


def assert_and_complete_in_tx(
    conn: sqlite3.Connection,
    *,
    fingerprint: str,
    owner_token: str,
    incident_id: str,
    now_iso: str,
) -> None:
    """Enforce ownership and duplicate-fingerprint fencing and mark completed inside the persistence tx."""
    row = conn.execute(
        "SELECT owner_token, status, incident_id FROM ingestion_idempotency WHERE fingerprint = ?",
        (fingerprint,),
    ).fetchone()
    if not row or row["status"] != "processing" or row["owner_token"] != owner_token:
        raise StaleReservationError(
            fingerprint=fingerprint,
            existing_incident_id=row["incident_id"] if row else None,
        )
    # Protect persistence even on legacy DBs where idx_incidents_alert_fingerprint_unique was skipped.
    existing_inc = _lookup_incident_by_fingerprint(conn, fingerprint)
    if existing_inc:
        raise StaleReservationError(
            fingerprint=fingerprint,
            existing_incident_id=existing_inc["incident_id"],
        )
    cur = conn.execute(
        """
        UPDATE ingestion_idempotency
        SET status = 'completed', incident_id = ?, lease_expires_at = 0, updated_at = ?
        WHERE fingerprint = ? AND owner_token = ? AND status = 'processing'
        """,
        (incident_id, now_iso, fingerprint, owner_token),
    )
    if cur.rowcount != 1:
        raise StaleReservationError(fingerprint=fingerprint)


def claim_fingerprint(
    *,
    fingerprint: str,
    source: str,
    lease_seconds: float = DEFAULT_RESERVATION_LEASE_SECONDS,
    check_webhook_delivery: bool = False,
    fallback_service: str = "unknown-service",
) -> ClaimResult:
    """Atomically claim a fingerprint or return the existing persisted incident / in-progress state."""
    now_ts = time.time()
    now_iso = utc_iso()
    new_owner = str(uuid.uuid4())
    lease_expires_at = now_ts + max(0.05, float(lease_seconds))

    with _immediate_tx() as conn:
        # 1. Always recover an already-persisted incident first (handles prior delivery-recording failure).
        existing_inc = _lookup_incident_by_fingerprint(conn, fingerprint)
        if existing_inc:
            _record_recovered_incident_reservation(
                conn,
                fingerprint=fingerprint,
                source=source,
                incident_id=existing_inc["incident_id"],
                now_iso=now_iso,
                now_ts=now_ts,
            )
            delivery_row = (
                conn.execute("SELECT * FROM webhook_deliveries WHERE fingerprint = ?", (fingerprint,)).fetchone()
                if check_webhook_delivery
                else None
            )
            return ClaimResult(
                state="existing",
                incident=existing_inc,
                delivery=dict(delivery_row) if delivery_row else None,
            )

        # 2. Check webhook_deliveries for legacy records whose incident may lack alert_fingerprint.
        if check_webhook_delivery:
            delivery_row = conn.execute(
                "SELECT * FROM webhook_deliveries WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            if delivery_row:
                inc_row = conn.execute(
                    "SELECT id, status, service FROM incidents WHERE id = ?",
                    (delivery_row["incident_id"],),
                ).fetchone()
                inc_info = {
                    "incident_id": delivery_row["incident_id"],
                    "status": inc_row["status"] if inc_row else delivery_row["alert_status"],
                    "service": inc_row["service"] if inc_row else fallback_service,
                }
                _record_recovered_incident_reservation(
                    conn,
                    fingerprint=fingerprint,
                    source=source,
                    incident_id=inc_info["incident_id"],
                    now_iso=now_iso,
                    now_ts=now_ts,
                )
                return ClaimResult(
                    state="existing",
                    incident=inc_info,
                    delivery=dict(delivery_row),
                )

        # 3. Attempt atomic reservation claim protected by PRIMARY KEY(fingerprint).
        try:
            conn.execute(
                """
                INSERT INTO ingestion_idempotency (
                    fingerprint, owner_token, source, status, incident_id, lease_expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, 'processing', NULL, ?, ?, ?)
                """,
                (fingerprint, new_owner, source, lease_expires_at, now_iso, now_iso),
            )
            return ClaimResult(state="claimed", owner_token=new_owner)
        except sqlite3.IntegrityError:
            pass

        # 4. Existing reservation: return completed incident, respect active lease, or reclaim stale lease.
        res = conn.execute(
            "SELECT * FROM ingestion_idempotency WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        if not res:
            conn.execute(
                """
                INSERT INTO ingestion_idempotency (
                    fingerprint, owner_token, source, status, incident_id, lease_expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, 'processing', NULL, ?, ?, ?)
                """,
                (fingerprint, new_owner, source, lease_expires_at, now_iso, now_iso),
            )
            return ClaimResult(state="claimed", owner_token=new_owner)

        if res["status"] == "completed" and res["incident_id"]:
            inc_row = conn.execute(
                "SELECT id, status, service FROM incidents WHERE id = ?",
                (res["incident_id"],),
            ).fetchone()
            if inc_row:
                return ClaimResult(
                    state="existing",
                    incident={
                        "incident_id": inc_row["id"],
                        "status": inc_row["status"],
                        "service": inc_row["service"],
                    },
                )
            # Referenced incident no longer exists (e.g. reset); reclaim safely.
            cur = conn.execute(
                """
                UPDATE ingestion_idempotency
                SET owner_token = ?, source = ?, status = 'processing', incident_id = NULL,
                    lease_expires_at = ?, updated_at = ?
                WHERE fingerprint = ? AND status = 'completed' AND incident_id = ?
                """,
                (new_owner, source, lease_expires_at, now_iso, fingerprint, res["incident_id"]),
            )
            if cur.rowcount == 1:
                return ClaimResult(state="claimed", owner_token=new_owner)
            return ClaimResult(state="in_progress")

        if float(res["lease_expires_at"] or 0.0) > now_ts:
            return ClaimResult(state="in_progress")

        # Stale processing lease: take over atomically only if still expired.
        cur = conn.execute(
            """
            UPDATE ingestion_idempotency
            SET owner_token = ?, source = ?, status = 'processing', incident_id = NULL,
                lease_expires_at = ?, updated_at = ?
            WHERE fingerprint = ? AND status = 'processing' AND lease_expires_at <= ?
            """,
            (new_owner, source, lease_expires_at, now_iso, fingerprint, now_ts),
        )
        if cur.rowcount == 1:
            return ClaimResult(state="claimed", owner_token=new_owner)
        return ClaimResult(state="in_progress")


def claim_or_wait(
    *,
    fingerprint: str,
    source: str,
    lease_seconds: float = DEFAULT_RESERVATION_LEASE_SECONDS,
    wait_timeout_seconds: float = DEFAULT_WAIT_TIMEOUT_SECONDS,
    poll_interval_seconds: float = DEFAULT_WAIT_POLL_INTERVAL_SECONDS,
    check_webhook_delivery: bool = False,
    fallback_service: str = "unknown-service",
) -> ClaimResult:
    """Claim a fingerprint, waiting briefly for an active peer owner to finish before retrying."""
    deadline = time.monotonic() + max(0.0, float(wait_timeout_seconds))
    while True:
        result = claim_fingerprint(
            fingerprint=fingerprint,
            source=source,
            lease_seconds=lease_seconds,
            check_webhook_delivery=check_webhook_delivery,
            fallback_service=fallback_service,
        )
        if result.state != "in_progress":
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return result
        time.sleep(min(poll_interval_seconds, remaining))


def renew_reservation(*, fingerprint: str, owner_token: str, lease_seconds: float) -> bool:
    """Extend an active reservation lease only while the caller still owns it."""
    now_iso = utc_iso()
    new_expiry = time.time() + max(0.05, float(lease_seconds))
    with _immediate_tx() as conn:
        cur = conn.execute(
            """
            UPDATE ingestion_idempotency
            SET lease_expires_at = ?, updated_at = ?
            WHERE fingerprint = ? AND owner_token = ? AND status = 'processing'
            """,
            (new_expiry, now_iso, fingerprint, owner_token),
        )
        return cur.rowcount == 1


def complete_reservation(
    *,
    fingerprint: str,
    owner_token: str,
    source: str,
    incident_id: str,
) -> bool:
    """Mark a reservation completed only if the caller still owns it (never overwrites another owner)."""
    del source  # kept for signature compatibility
    now_iso = utc_iso()
    with _immediate_tx() as conn:
        cur = conn.execute(
            """
            UPDATE ingestion_idempotency
            SET status = 'completed', incident_id = ?, lease_expires_at = 0, updated_at = ?
            WHERE fingerprint = ? AND owner_token = ? AND status = 'processing'
            """,
            (incident_id, now_iso, fingerprint, owner_token),
        )
        if cur.rowcount == 1:
            return True
        row = conn.execute(
            "SELECT owner_token, status, incident_id FROM ingestion_idempotency WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        return bool(
            row
            and row["status"] == "completed"
            and row["owner_token"] == owner_token
            and row["incident_id"] == incident_id
        )


def release_reservation(
    *,
    fingerprint: str,
    owner_token: str,
    source: str,
) -> str | None:
    """Release an owned processing reservation on failure, or return an existing incident without clobbering a new owner."""
    now_iso = utc_iso()
    now_ts = time.time()
    with _immediate_tx() as conn:
        existing_inc = _lookup_incident_by_fingerprint(conn, fingerprint)
        if existing_inc:
            _record_recovered_incident_reservation(
                conn,
                fingerprint=fingerprint,
                source=source,
                incident_id=existing_inc["incident_id"],
                now_iso=now_iso,
                now_ts=now_ts,
                owner_token=owner_token,
            )
            return existing_inc["incident_id"]
        conn.execute(
            """
            DELETE FROM ingestion_idempotency
            WHERE fingerprint = ? AND owner_token = ? AND status = 'processing'
            """,
            (fingerprint, owner_token),
        )
        return None


def upsert_webhook_delivery(
    *,
    fingerprint: str,
    receiver: str,
    incident_id: str,
    alert_status: str,
    now_iso: str,
    increment_on_conflict: bool = True,
) -> int:
    """Atomically insert or update a webhook_deliveries row, preserving first_seen_at and hit_count."""
    with _immediate_tx() as conn:
        if increment_on_conflict:
            conn.execute(
                """
                INSERT INTO webhook_deliveries (
                    fingerprint, receiver, incident_id, alert_status, hit_count, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    hit_count = webhook_deliveries.hit_count + 1,
                    last_seen_at = excluded.last_seen_at
                """,
                (fingerprint, receiver, incident_id, alert_status, now_iso, now_iso),
            )
        else:
            conn.execute(
                """
                INSERT INTO webhook_deliveries (
                    fingerprint, receiver, incident_id, alert_status, hit_count, first_seen_at, last_seen_at
                ) VALUES (?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(fingerprint) DO NOTHING
                """,
                (fingerprint, receiver, incident_id, alert_status, now_iso, now_iso),
            )
        row = conn.execute(
            "SELECT hit_count FROM webhook_deliveries WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        return int(row["hit_count"]) if row else 1


class ReservationHeartbeat:
    """Keep an active reservation lease alive while the owning worker is still running."""

    def __init__(
        self,
        *,
        fingerprint: str,
        owner_token: str,
        lease_seconds: float = DEFAULT_RESERVATION_LEASE_SECONDS,
    ) -> None:
        self.fingerprint = fingerprint
        self.owner_token = owner_token
        self.lease_seconds = lease_seconds
        self._stop = threading.Event()
        self.ownership_lost = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        interval = max(0.05, self.lease_seconds / 3.0)
        while not self._stop.wait(interval):
            try:
                if not renew_reservation(
                    fingerprint=self.fingerprint,
                    owner_token=self.owner_token,
                    lease_seconds=self.lease_seconds,
                ):
                    self.ownership_lost.set()
                    break
            except Exception:
                # Best-effort lease renewal; persistence/completion enforces ownership in DB.
                pass

    def __enter__(self) -> "ReservationHeartbeat":
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        self._thread.join(timeout=1.0)
