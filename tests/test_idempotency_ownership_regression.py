from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import threading
import time

import pytest
from fastapi.testclient import TestClient

from backend.app.config import settings
from backend.app.db.database import init_db
from backend.app.db.seed import seed_database
from backend.app.services.idempotency import (
    ReservationHeartbeat,
    claim_fingerprint,
    complete_reservation,
    release_reservation,
    renew_reservation,
)


ADMIN_EMAIL = "own.admin@aegisops.test"
ADMIN_PW = "Harbor-Quartz-Lantern-Passphrase-2026!"
WEBHOOK_SECRET = "own-webhook-secret-aegisops"


def _read_reservation(db_file: Path, fingerprint: str) -> sqlite3.Row | None:
    """Open a fresh independent SQLite connection and read the reservation row."""
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(
            "SELECT fingerprint, owner_token, source, status, incident_id, lease_expires_at, created_at, updated_at "
            "FROM ingestion_idempotency WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
    finally:
        conn.close()


def _expire_lease(db_file: Path, fingerprint: str, expired_ts: float | None = None) -> float:
    """Force lease expiration via a separate SQLite connection."""
    ts = expired_ts if expired_ts is not None else time.time() - 10.0
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        conn.execute(
            "UPDATE ingestion_idempotency SET lease_expires_at = ? WHERE fingerprint = ?",
            (ts, fingerprint),
        )
        conn.commit()
    finally:
        conn.close()
    return ts


def _incident_count(db_file: Path, fingerprint: str) -> int:
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        return int(
            conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?",
                (fingerprint,),
            ).fetchone()[0]
        )
    finally:
        conn.close()


def _signed_headers(raw_body: bytes) -> dict[str, str]:
    sig = hmac.new(WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Aegis-Signature": f"sha256={sig}",
    }


def _webhook_payload(fingerprint: str, service: str = "web-03") -> bytes:
    return json.dumps(
        {
            "receiver": "prometheus-prod",
            "status": "firing",
            "alerts": [
                {
                    "fingerprint": fingerprint,
                    "labels": {
                        "alertname": "HighCPUUtilization",
                        "service": service,
                        "severity": "medium",
                    },
                    "annotations": {
                        "summary": f"CPU spike on {service}",
                        "description": "cpu_utilization sustained > 96%",
                    },
                }
            ],
        }
    ).encode("utf-8")


@pytest.fixture()
def own_db(tmp_path: Path, monkeypatch) -> Path:
    db_file = tmp_path / "ownership_regression.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    init_db()
    return db_file


@pytest.fixture()
def own_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "ownership_api.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "execution_mode", "DEMO")
    monkeypatch.setattr(settings, "isolated_test_mode", False)
    monkeypatch.setattr(settings, "auth_jwt_secret", "ownership-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "auth_secret", "ownership-jwt-secret-key-min-32-bytes")
    monkeypatch.setattr(settings, "alertmanager_webhook_secret", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "webhook_secret", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)

    from backend.app.api.routes import orchestrator
    from backend.app.main import app
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.user_service import user_service

    rate_limiter.clear()
    orchestrator.gemini.configure("")
    seed_database(force=True)
    user_service.create_user(
        full_name="Ownership Admin",
        email=ADMIN_EMAIL,
        password=ADMIN_PW,
        role="ADMIN",
        must_change_password=False,
    )

    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PW})
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        yield client, headers, db_file, orchestrator


def test_1_stale_worker_ownership_protection(own_db: Path):
    fp = "ownership-test-001"

    # 1-2. Worker A claims fingerprint and save owner_token.
    claim_a = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=5.0)
    assert claim_a.state == "claimed"
    token_a = claim_a.owner_token
    assert token_a

    row_after_a = _read_reservation(own_db, fp)
    assert row_after_a is not None
    assert row_after_a["owner_token"] == token_a
    assert row_after_a["status"] == "processing"
    assert row_after_a["lease_expires_at"] > time.time()
    assert _incident_count(own_db, fp) == 0

    # 3. Force reservation lease to expire.
    _expire_lease(own_db, fp)
    expired_row = _read_reservation(own_db, fp)
    assert expired_row is not None
    assert expired_row["lease_expires_at"] <= time.time()

    # 4-6. Worker B claims same fingerprint and owns the reservation.
    claim_b = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=30.0)
    assert claim_b.state == "claimed"
    token_b = claim_b.owner_token
    assert token_b and token_b != token_a

    row_after_b = _read_reservation(own_db, fp)
    assert row_after_b is not None
    assert row_after_b["owner_token"] == token_b
    assert row_after_b["status"] == "processing"
    lease_b = row_after_b["lease_expires_at"]
    assert lease_b > time.time()

    # 7. Stale Worker A attempts complete_reservation().
    completed_a = complete_reservation(
        fingerprint=fp,
        owner_token=token_a,
        source="ingest",
        incident_id="INC-STALE-WORKER-A",
    )
    assert completed_a is False

    # 8. Read reservation directly from SQLite: Worker B still owns it unchanged.
    row_after_stale_complete = _read_reservation(own_db, fp)
    assert row_after_stale_complete is not None
    assert row_after_stale_complete["owner_token"] == token_b
    assert row_after_stale_complete["status"] == "processing"
    assert row_after_stale_complete["incident_id"] is None
    assert row_after_stale_complete["lease_expires_at"] == lease_b
    assert _incident_count(own_db, fp) == 0

    # Worker B can still complete the reservation cleanly.
    completed_b = complete_reservation(
        fingerprint=fp,
        owner_token=token_b,
        source="ingest",
        incident_id="INC-WORKER-B",
    )
    assert completed_b is True

    row_after_b_complete = _read_reservation(own_db, fp)
    assert row_after_b_complete is not None
    assert row_after_b_complete["owner_token"] == token_b
    assert row_after_b_complete["status"] == "completed"
    assert row_after_b_complete["incident_id"] == "INC-WORKER-B"
    assert row_after_b_complete["lease_expires_at"] == 0


def test_2_stale_release_protection(own_db: Path):
    fp = "release-test-002"

    # 1. Worker A claims fingerprint.
    claim_a = claim_fingerprint(fingerprint=fp, source="webhook", lease_seconds=5.0)
    assert claim_a.state == "claimed" and claim_a.owner_token
    token_a = claim_a.owner_token

    # 2. Expire Worker A's lease.
    _expire_lease(own_db, fp)

    # 3. Worker B takes over.
    claim_b = claim_fingerprint(fingerprint=fp, source="webhook", lease_seconds=30.0)
    assert claim_b.state == "claimed" and claim_b.owner_token
    token_b = claim_b.owner_token
    assert token_b != token_a

    row_before_release = _read_reservation(own_db, fp)
    assert row_before_release is not None
    lease_b = row_before_release["lease_expires_at"]

    # 4. Worker A calls release_reservation().
    recovered_id = release_reservation(fingerprint=fp, owner_token=token_a, source="webhook")
    assert recovered_id is None

    # Verify directly in SQLite that Worker B's reservation is untouched.
    row_after_release = _read_reservation(own_db, fp)
    assert row_after_release is not None
    assert row_after_release["owner_token"] == token_b
    assert row_after_release["status"] == "processing"
    assert row_after_release["incident_id"] is None
    assert row_after_release["lease_expires_at"] == lease_b
    assert _incident_count(own_db, fp) == 0


def test_3_heartbeat_ownership_protection(own_db: Path):
    fp = "heartbeat-test-003"

    # 1. Worker A claims fingerprint.
    claim_a = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=5.0)
    assert claim_a.state == "claimed" and claim_a.owner_token
    token_a = claim_a.owner_token

    # 2. Expire lease and let Worker B take over.
    _expire_lease(own_db, fp)
    claim_b = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=45.0)
    assert claim_b.state == "claimed" and claim_b.owner_token
    token_b = claim_b.owner_token
    assert token_b != token_a

    row_before_hb = _read_reservation(own_db, fp)
    assert row_before_hb is not None
    lease_b = row_before_hb["lease_expires_at"]

    # 3a. Direct renew_reservation() by stale Worker A must fail without changing Worker B's lease.
    assert renew_reservation(fingerprint=fp, owner_token=token_a, lease_seconds=999.0) is False

    # 3b. ReservationHeartbeat by stale Worker A must detect ownership_lost and leave Worker B untouched.
    with ReservationHeartbeat(fingerprint=fp, owner_token=token_a, lease_seconds=0.15) as hb:
        assert hb.ownership_lost.wait(timeout=1.0)

    row_after_hb = _read_reservation(own_db, fp)
    assert row_after_hb is not None
    assert row_after_hb["owner_token"] == token_b
    assert row_after_hb["status"] == "processing"
    assert row_after_hb["lease_expires_at"] == lease_b
    assert _incident_count(own_db, fp) == 0


def test_4_concurrent_execution_protection(own_client, monkeypatch):
    client, headers, db_file, orchestrator = own_client
    orig_ingest = orchestrator.ingest_custom_incident
    calls = 0
    calls_lock = threading.Lock()
    entered = threading.Event()

    def spy_ingest(*args, **kwargs):
        nonlocal calls
        with calls_lock:
            calls += 1
        entered.set()
        time.sleep(0.1)
        return orig_ingest(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", spy_ingest)

    # 4a. Concurrent POST /api/incidents/ingest with same Idempotency-Key.
    idem_key = "concurrent-own-ingest-004"
    ingest_fp = hashlib.sha256(f"ingest:{idem_key}".encode("utf-8")).hexdigest()

    def _send_ingest(idx: int):
        if idx == 1:
            entered.wait(timeout=3.0)
        return client.post(
            "/api/incidents/ingest",
            headers={**headers, "Idempotency-Key": idem_key},
            json={
                "title": "CPU spike on web-03",
                "service": "web-03",
                "severity": "Medium",
                "raw_alerts": ["cpu_utilization > 96%"],
                "raw_logs": ["WARN worker threads pegged"],
                "require_human_approval": True,
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1, r2 = list(pool.map(_send_ingest, range(2)))

    assert r1.status_code == 200 and r2.status_code == 200
    j1, j2 = r1.json(), r2.json()
    assert calls == 1
    assert j1["incident"]["incident_id"] == j2["incident"]["incident_id"]
    assert sorted([bool(j1.get("deduplicated")), bool(j2.get("deduplicated"))]) == [False, True]
    assert _incident_count(db_file, ingest_fp) == 1
    res_ingest = _read_reservation(db_file, ingest_fp)
    assert res_ingest is not None
    assert res_ingest["status"] == "completed"
    assert res_ingest["incident_id"] == j1["incident"]["incident_id"]
    assert res_ingest["lease_expires_at"] == 0

    # 4b. Concurrent POST /api/webhooks/alertmanager with same fingerprint.
    calls = 0
    entered.clear()
    raw_wh = _webhook_payload("fp-concurrent-own-wh-004")

    def _send_wh(idx: int):
        if idx == 1:
            entered.wait(timeout=3.0)
        return client.post("/api/webhooks/alertmanager", content=raw_wh, headers=_signed_headers(raw_wh))

    with ThreadPoolExecutor(max_workers=2) as pool:
        w1, w2 = list(pool.map(_send_wh, range(2)))

    assert w1.status_code == 200 and w2.status_code == 200
    wj1, wj2 = w1.json(), w2.json()
    assert calls == 1
    assert wj1["fingerprint"] == wj2["fingerprint"]
    assert wj1["incident"]["incident_id"] == wj2["incident"]["incident_id"]
    assert sorted([bool(wj1["deduplicated"]), bool(wj2["deduplicated"])]) == [False, True]
    wh_fp = wj1["fingerprint"]
    assert _incident_count(db_file, wh_fp) == 1
    res_wh = _read_reservation(db_file, wh_fp)
    assert res_wh is not None
    assert res_wh["status"] == "completed"
    assert res_wh["incident_id"] == wj1["incident"]["incident_id"]
    assert res_wh["lease_expires_at"] == 0

    conn = sqlite3.connect(str(db_file), timeout=5.0)
    try:
        hit_count = conn.execute(
            "SELECT hit_count FROM webhook_deliveries WHERE fingerprint = ?",
            (wh_fp,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert hit_count == 2


def test_5_incident_persistence_recovery(own_client, monkeypatch):
    from backend.app.api import routes

    client, _headers, db_file, orchestrator = own_client
    orig_ingest = orchestrator.ingest_custom_incident
    orig_upsert = routes.upsert_webhook_delivery
    ingest_calls = 0
    fail_once = {"armed": True}

    def spy_ingest(*args, **kwargs):
        nonlocal ingest_calls
        ingest_calls += 1
        return orig_ingest(*args, **kwargs)

    def flaky_upsert(*args, **kwargs):
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise sqlite3.OperationalError("simulated webhook_deliveries write failure")
        return orig_upsert(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", spy_ingest)
    monkeypatch.setattr(routes, "upsert_webhook_delivery", flaky_upsert)

    raw = _webhook_payload("fp-recovery-own-005")

    # 1-2. First delivery persists incident, then fails while recording webhook_deliveries.
    with TestClient(client.app, raise_server_exceptions=False) as nr_client:
        first = nr_client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert first.status_code == 500
    assert ingest_calls == 1

    # Verify actual SQLite state: incident persisted, reservation completed, delivery row missing.
    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        inc_row = conn.execute(
            "SELECT id, alert_fingerprint FROM incidents ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        assert inc_row is not None and inc_row["alert_fingerprint"] is not None
        fp = inc_row["alert_fingerprint"]
        persisted_inc_id = inc_row["id"]
        deliv_before = conn.execute(
            "SELECT COUNT(*) FROM webhook_deliveries WHERE fingerprint = ?",
            (fp,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert deliv_before == 0
    assert _incident_count(db_file, fp) == 1
    res_before = _read_reservation(db_file, fp)
    assert res_before is not None
    assert res_before["status"] == "completed"
    assert res_before["incident_id"] == persisted_inc_id
    assert res_before["lease_expires_at"] == 0

    # 3-6. Retry recovers existing incident without re-running orchestrator and repairs delivery row.
    retry = client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert retry.status_code == 200
    rj = retry.json()
    assert rj["deduplicated"] is True
    assert rj["incident_id"] == persisted_inc_id
    assert ingest_calls == 1
    assert _incident_count(db_file, fp) == 1

    conn = sqlite3.connect(str(db_file), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        deliv_after = conn.execute(
            "SELECT incident_id, hit_count FROM webhook_deliveries WHERE fingerprint = ?",
            (fp,),
        ).fetchone()
    finally:
        conn.close()
    assert deliv_after is not None
    assert deliv_after["incident_id"] == persisted_inc_id
    assert deliv_after["hit_count"] == 1
