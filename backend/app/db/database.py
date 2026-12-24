from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Iterator

from backend.app.config import settings
from backend.app.db.migrations import run_all_migrations


def get_db_path() -> Path:
    db_path = Path(settings.database_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return db_path


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(get_db_path()), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def run_migrations(conn: sqlite3.Connection) -> None:
    run_all_migrations(conn)


def init_db() -> None:
    with db_session() as conn:
        run_all_migrations(conn)


def compute_event_hash(
    prev_hash: str,
    event_id: str,
    timestamp_utc: str,
    incident_id: str,
    agent: str,
    event_type: str,
    details: str,
    actor: str,
    result: str,
    payload_json: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "event_id": event_id,
            "timestamp_utc": timestamp_utc,
            "incident_id": incident_id,
            "agent": agent,
            "event_type": event_type,
            "details": details,
            "actor": actor,
            "result": result,
            "payload": json.loads(payload_json),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
