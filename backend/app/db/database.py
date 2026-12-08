import hashlib
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from backend.app.config import settings

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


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


def init_db() -> None:
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with db_session() as conn:
        cols = {
            r["name"]
            for r in conn.execute("PRAGMA table_info(incidents)").fetchall()
        }
        has_notif = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='notifications'"
        ).fetchone()
        has_telemetry = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='service_telemetry'"
        ).fetchone()
        if (cols and "date_bucket" not in cols) or (cols and not has_notif) or (cols and not has_telemetry):
            for tbl in (
                "service_telemetry",
                "notifications",
                "timeline_events",
                "hypotheses",
                "remediation_steps",
                "approvals",
                "audit_events",
                "kb_documents",
                "agents",
                "simulation_runs",
                "evaluation_runs",
                "incidents",
            ):
                conn.execute(f"DROP TABLE IF EXISTS {tbl}")
        conn.executescript(schema_sql)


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
