from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import time

import pytest
from fastapi.testclient import TestClient

from backend.app.config import settings


ADMIN_EMAIL = "idem.admin@aegisops.test"
ADMIN_PW = "Harbor-Quartz-Lantern-Passphrase-2026!"
WEBHOOK_SECRET = "idem-webhook-secret-aegisops"


@pytest.fixture()
def idem_client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "idem_test.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "execution_mode", "DEMO")
    monkeypatch.setattr(settings, "isolated_test_mode", False)
    monkeypatch.setattr(settings, "auth_jwt_secret", "idem-jwt-secret-key-min-32-bytes-long")
    monkeypatch.setattr(settings, "auth_secret", "idem-jwt-secret-key-min-32-bytes-long")
    monkeypatch.setattr(settings, "alertmanager_webhook_secret", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "webhook_secret", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)

    from backend.app.api.routes import orchestrator
    from backend.app.db.seed import seed_database
    from backend.app.main import app
    from backend.app.security.rate_limiter import rate_limiter
    from backend.app.services.user_service import user_service

    rate_limiter.clear()
    orchestrator.gemini.configure("")
    seed_database(force=True)
    user_service.create_user(
        full_name="Idempotency Admin",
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


def _signed_headers(raw_body: bytes) -> dict[str, str]:
    sig = hmac.new(WEBHOOK_SECRET.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Aegis-Signature": f"sha256={sig}",
    }


def _webhook_body(fingerprint: str, service: str = "web-03") -> bytes:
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


def test_concurrent_ingest_same_idempotency_key_executes_once(idem_client, monkeypatch):
    client, headers, db_file, orchestrator = idem_client
    orig_ingest = orchestrator.ingest_custom_incident
    calls = 0
    call_lock = threading.Lock()
    entered = threading.Event()

    def slow_ingest(*args, **kwargs):
        nonlocal calls
        with call_lock:
            calls += 1
        entered.set()
        time.sleep(0.12)
        return orig_ingest(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", slow_ingest)

    def _send(idx: int):
        if idx == 1:
            entered.wait(timeout=3.0)
        return client.post(
            "/api/incidents/ingest",
            headers={**headers, "Idempotency-Key": "concurrent-ingest-key-001"},
            json={
                "title": "High CPU spike on web-03",
                "service": "web-03",
                "severity": "Medium",
                "raw_alerts": ["cpu_utilization > 96%"],
                "raw_logs": ["WARN worker threads pegged"],
                "require_human_approval": True,
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1, r2 = list(pool.map(_send, range(2)))

    assert r1.status_code == 200 and r2.status_code == 200
    j1, j2 = r1.json(), r2.json()
    assert calls == 1
    assert j1["incident"]["incident_id"] == j2["incident"]["incident_id"]
    dedup_flags = sorted([bool(j1.get("deduplicated")), bool(j2.get("deduplicated"))])
    assert dedup_flags == [False, True]

    fp = hashlib.sha256(b"ingest:concurrent-ingest-key-001").hexdigest()
    conn = sqlite3.connect(str(db_file))
    try:
        inc_cnt = conn.execute("SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?", (fp,)).fetchone()[0]
    finally:
        conn.close()
    assert inc_cnt == 1


def test_ingest_without_idempotency_key_creates_separate_incidents(idem_client):
    client, headers, _db_file, _orchestrator = idem_client
    payload = {
        "title": "High CPU spike on web-03",
        "service": "web-03",
        "severity": "Medium",
        "raw_alerts": ["cpu_utilization > 96%"],
        "raw_logs": ["WARN worker threads pegged"],
        "require_human_approval": True,
    }
    r1 = client.post("/api/incidents/ingest", headers=headers, json=payload)
    r2 = client.post("/api/incidents/ingest", headers=headers, json=payload)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["incident"]["incident_id"] != r2.json()["incident"]["incident_id"]


def test_concurrent_webhooks_same_fingerprint_execute_once_and_count_hits(idem_client, monkeypatch):
    client, _headers, db_file, orchestrator = idem_client
    orig_ingest = orchestrator.ingest_custom_incident
    calls = 0
    call_lock = threading.Lock()
    entered = threading.Event()

    def slow_ingest(*args, **kwargs):
        nonlocal calls
        with call_lock:
            calls += 1
        entered.set()
        time.sleep(0.12)
        return orig_ingest(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", slow_ingest)
    raw = _webhook_body("fp-concurrent-wh-001")

    def _send(idx: int):
        if idx == 1:
            entered.wait(timeout=3.0)
        return client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1, r2 = list(pool.map(_send, range(2)))

    assert r1.status_code == 200 and r2.status_code == 200
    j1, j2 = r1.json(), r2.json()
    assert calls == 1
    assert j1["fingerprint"] == j2["fingerprint"]
    assert j1["incident"]["incident_id"] == j2["incident"]["incident_id"]
    assert sorted([bool(j1["deduplicated"]), bool(j2["deduplicated"])]) == [False, True]

    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        inc_cnt = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?",
            (j1["fingerprint"],),
        ).fetchone()[0]
        deliv = conn.execute(
            "SELECT hit_count, first_seen_at, last_seen_at FROM webhook_deliveries WHERE fingerprint = ?",
            (j1["fingerprint"],),
        ).fetchone()
    finally:
        conn.close()
    assert inc_cnt == 1
    assert deliv is not None
    assert deliv["hit_count"] == 2
    assert deliv["first_seen_at"] <= deliv["last_seen_at"]


def test_different_fingerprints_process_independently(idem_client):
    client, _headers, _db_file, _orchestrator = idem_client
    b1 = _webhook_body("fp-distinct-A")
    b2 = _webhook_body("fp-distinct-B")
    r1 = client.post("/api/webhooks/alertmanager", content=b1, headers=_signed_headers(b1))
    r2 = client.post("/api/webhooks/alertmanager", content=b2, headers=_signed_headers(b2))
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["deduplicated"] is False and r2.json()["deduplicated"] is False
    assert r1.json()["incident"]["incident_id"] != r2.json()["incident"]["incident_id"]


def test_webhook_delivery_failure_recovers_incident_and_repairs_delivery_on_retry(idem_client, monkeypatch):
    client, _headers, db_file, orchestrator = idem_client
    from backend.app.api import routes

    orig_ingest = orchestrator.ingest_custom_incident
    orig_upsert = routes.upsert_webhook_delivery
    ingest_calls = 0

    def counting_ingest(*args, **kwargs):
        nonlocal ingest_calls
        ingest_calls += 1
        return orig_ingest(*args, **kwargs)

    fail_once = {"armed": True}

    def flaky_upsert(*args, **kwargs):
        if fail_once["armed"]:
            fail_once["armed"] = False
            raise sqlite3.OperationalError("simulated delivery table write failure")
        return orig_upsert(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", counting_ingest)
    monkeypatch.setattr(routes, "upsert_webhook_delivery", flaky_upsert)

    raw = _webhook_body("fp-delivery-fail-001")
    with TestClient(client.app, raise_server_exceptions=False) as non_raising_client:
        first = non_raising_client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert first.status_code == 500
    assert ingest_calls == 1

    # Retry must recover persisted incident without re-running pipeline and repair webhook_deliveries.
    retry = client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert retry.status_code == 200
    rj = retry.json()
    assert rj["deduplicated"] is True
    assert ingest_calls == 1

    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        deliv = conn.execute(
            "SELECT incident_id, hit_count FROM webhook_deliveries WHERE fingerprint = ?",
            (rj["fingerprint"],),
        ).fetchone()
    finally:
        conn.close()
    assert deliv is not None
    assert deliv["incident_id"] == rj["incident_id"]
    assert deliv["hit_count"] == 1

    # Subsequent duplicate increments hit_count to 2.
    dup = client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert dup.status_code == 200 and dup.json()["deduplicated"] is True
    assert ingest_calls == 1
    conn = sqlite3.connect(str(db_file))
    try:
        hits = conn.execute(
            "SELECT hit_count FROM webhook_deliveries WHERE fingerprint = ?",
            (rj["fingerprint"],),
        ).fetchone()[0]
    finally:
        conn.close()
    assert hits == 2


def test_failed_processing_before_persistence_releases_reservation_and_allows_retry(idem_client, monkeypatch):
    client, headers, _db_file, orchestrator = idem_client
    orig_ingest = orchestrator.ingest_custom_incident
    attempts = 0

    def fail_then_succeed(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ValueError("transient pre-persistence validation error")
        return orig_ingest(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", fail_then_succeed)
    req_body = {
        "title": "CPU spike on web-03",
        "service": "web-03",
        "severity": "Medium",
        "raw_alerts": ["cpu_utilization > 96%"],
        "raw_logs": ["WARN worker threads pegged"],
        "require_human_approval": True,
    }
    idem_headers = {**headers, "Idempotency-Key": "retry-after-fail-key"}
    first = client.post("/api/incidents/ingest", headers=idem_headers, json=req_body)
    assert first.status_code == 400
    assert attempts == 1

    second = client.post("/api/incidents/ingest", headers=idem_headers, json=req_body)
    assert second.status_code == 200
    assert second.json().get("deduplicated") is not True
    assert attempts == 2


def test_reservation_ownership_heartbeat_stale_recovery_and_multiprocess_claim(tmp_path: Path, monkeypatch):
    from backend.app.db.database import init_db
    from backend.app.services.idempotency import (
        ReservationHeartbeat,
        claim_fingerprint,
        release_reservation,
    )

    db_file = tmp_path / "mp_idem.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    init_db()

    # Active lease protected by heartbeat cannot be taken over by a second worker.
    c1 = claim_fingerprint(fingerprint="fp-lease-1", source="ingest", lease_seconds=0.15)
    assert c1.state == "claimed" and c1.owner_token
    with ReservationHeartbeat(fingerprint="fp-lease-1", owner_token=c1.owner_token, lease_seconds=0.15):
        time.sleep(0.25)
        c2 = claim_fingerprint(fingerprint="fp-lease-1", source="ingest", lease_seconds=0.15)
        assert c2.state == "in_progress"

    # Once heartbeat stops and lease expires, a second worker safely takes over.
    time.sleep(0.2)
    c3 = claim_fingerprint(fingerprint="fp-lease-1", source="ingest", lease_seconds=5.0)
    assert c3.state == "claimed" and c3.owner_token != c1.owner_token

    # Original (stale) owner cannot release the new owner's reservation.
    release_reservation(fingerprint="fp-lease-1", owner_token=c1.owner_token, source="ingest")
    c4 = claim_fingerprint(fingerprint="fp-lease-1", source="ingest", lease_seconds=5.0)
    assert c4.state == "in_progress"

    # Two separate OS processes claiming the same fingerprint concurrently: exactly one wins.
    code = (
        "import os, sys, time; "
        "from backend.app.config import settings; "
        "from backend.app.services.idempotency import claim_fingerprint; "
        "settings.database_path = sys.argv[1]; "
        "r = claim_fingerprint(fingerprint='fp-xproc', source='webhook', lease_seconds=10.0); "
        "print(r.state)"
    )
    p1 = subprocess.Popen([sys.executable, "-c", code, str(db_file)], stdout=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-c", code, str(db_file)], stdout=subprocess.PIPE, text=True)
    out1 = p1.communicate(timeout=10)[0].strip()
    out2 = p2.communicate(timeout=10)[0].strip()
    assert sorted([out1, out2]) == ["claimed", "in_progress"]


def test_migration_v5_preserves_duplicates_and_enforces_unique_when_clean(tmp_path: Path):
    from backend.app.db.migrations import run_all_migrations

    # Legacy DB with duplicate non-null alert_fingerprint must preserve all rows without failing.
    dup_db = tmp_path / "dup_fp.db"
    conn = sqlite3.connect(str(dup_db))
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE incidents (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            service TEXT NOT NULL,
            service_detail TEXT NOT NULL,
            severity TEXT NOT NULL CHECK(severity IN ('Low','Medium','High','Critical')),
            status TEXT NOT NULL CHECK(status IN ('Investigating','Awaiting Approval','Approved','Executing','Validating','Resolved','Rolled Back','Escalated','Failed')),
            assigned_agent TEXT NOT NULL,
            agent_short TEXT NOT NULL,
            ttr_seconds INTEGER,
            ttr_display TEXT NOT NULL DEFAULT '—',
            opened_at TEXT NOT NULL,
            opened_relative TEXT NOT NULL DEFAULT 'just now',
            date_bucket TEXT NOT NULL DEFAULT '24h',
            resolved_at TEXT,
            is_simulated INTEGER NOT NULL DEFAULT 0,
            execution_mode TEXT NOT NULL DEFAULT 'DEMO',
            alert_fingerprint TEXT,
            summary_text TEXT,
            pipeline_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            validation_json TEXT NOT NULL DEFAULT '{}'
        );
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint)
        VALUES ('INC-DUP-1', 'Dup 1', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:00:00+00:00', 'shared-fp');
        INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint)
        VALUES ('INC-DUP-2', 'Dup 2', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:01:00+00:00', 'shared-fp');
        """
    )
    run_all_migrations(conn)
    assert conn.execute("SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = 'shared-fp'").fetchone()[0] == 2
    assert conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='ingestion_idempotency'").fetchone() is not None
    idx = conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_incidents_alert_fingerprint_unique'").fetchone()
    assert idx is None
    conn.close()

    # Clean DB gets the partial unique index and rejects duplicate non-null alert_fingerprint inserts.
    clean_db = tmp_path / "clean_fp.db"
    cconn = sqlite3.connect(str(clean_db))
    cconn.row_factory = sqlite3.Row
    run_all_migrations(cconn)
    idx_clean = cconn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_incidents_alert_fingerprint_unique'"
    ).fetchone()
    assert idx_clean is not None
    cconn.execute(
        "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-U-1', 'U1', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:00:00+00:00', 'unique-fp')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        cconn.execute(
            "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-U-2', 'U2', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:01:00+00:00', 'unique-fp')"
        )
    # Multiple NULL fingerprints remain allowed.
    cconn.execute(
        "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-N-1', 'N1', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:00:00+00:00', NULL)"
    )
    cconn.execute(
        "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-N-2', 'N2', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:01:00+00:00', NULL)"
    )
    cconn.close()


def test_stale_worker_cannot_overwrite_new_owner_or_persist_without_unique_index(tmp_path: Path, monkeypatch):
    from backend.app.db.migrations import run_all_migrations
    from backend.app.db.seed import seed_database
    from backend.app.services.idempotency import (
        ReservationHeartbeat,
        StaleReservationError,
        claim_fingerprint,
        complete_reservation,
        release_reservation,
    )
    from backend.app.services.orchestrator import MultiAgentOrchestrator

    # Build a legacy DB with pre-existing duplicate fingerprints so migration v5 skips the unique index.
    db_file = tmp_path / "stale_owner_no_idx.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    seed_database(force=True)
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("DROP INDEX IF EXISTS idx_incidents_alert_fingerprint_unique")
        conn.execute(
            "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-LEG-1', 'L1', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:00:00+00:00', 'legacy-dup-fp')"
        )
        conn.execute(
            "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-LEG-2', 'L2', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:01:00+00:00', 'legacy-dup-fp')"
        )
        conn.execute("DELETE FROM schema_migrations WHERE version = 5")
        conn.commit()
        run_all_migrations(conn)
        idx = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_incidents_alert_fingerprint_unique'"
        ).fetchone()
        assert idx is None
    finally:
        conn.close()

    fp = "fp-takeover-race-001"
    orch = MultiAgentOrchestrator()

    # 1. Worker A claims fingerprint with short lease.
    claim_a = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=0.1)
    assert claim_a.state == "claimed" and claim_a.owner_token

    # 2. Worker A's lease expires.
    time.sleep(0.15)

    # 3. Worker B takes over ownership.
    claim_b = claim_fingerprint(fingerprint=fp, source="ingest", lease_seconds=5.0)
    assert claim_b.state == "claimed" and claim_b.owner_token
    assert claim_b.owner_token != claim_a.owner_token

    # 4. Worker A heartbeat detects lost ownership.
    with ReservationHeartbeat(fingerprint=fp, owner_token=claim_a.owner_token, lease_seconds=0.15) as hb:
        assert hb.ownership_lost.wait(timeout=1.0)

    # 5. Worker A calling complete_reservation must return False and leave Worker B's active reservation intact.
    assert (
        complete_reservation(
            fingerprint=fp,
            owner_token=claim_a.owner_token,
            source="ingest",
            incident_id="INC-STALE-A",
        )
        is False
    )
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        res_row = conn.execute("SELECT owner_token, status, incident_id FROM ingestion_idempotency WHERE fingerprint = ?", (fp,)).fetchone()
    finally:
        conn.close()
    assert res_row["owner_token"] == claim_b.owner_token
    assert res_row["status"] == "processing"
    assert res_row["incident_id"] is None

    # 6. Worker A calling ingest_custom_incident must be rejected even without unique index; 0 incidents written.
    with pytest.raises(StaleReservationError):
        orch.ingest_custom_incident(
            title="Stale worker CPU spike",
            service="web-03",
            severity="Medium",
            raw_alerts=["cpu_utilization > 96%"],
            raw_logs=["WARN stale worker"],
            require_human_approval=True,
            alert_fingerprint=fp,
            idempotency_owner_token=claim_a.owner_token,
        )
    conn = sqlite3.connect(str(db_file))
    try:
        assert conn.execute("SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?", (fp,)).fetchone()[0] == 0
    finally:
        conn.close()

    # 7. Worker A calling release_reservation must not affect Worker B's reservation.
    assert release_reservation(fingerprint=fp, owner_token=claim_a.owner_token, source="ingest") is None
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        res_row = conn.execute("SELECT owner_token, status FROM ingestion_idempotency WHERE fingerprint = ?", (fp,)).fetchone()
    finally:
        conn.close()
    assert res_row["owner_token"] == claim_b.owner_token
    assert res_row["status"] == "processing"

    # 8. Worker B succeeds and persists the single incident atomically with reservation completion.
    inc_b = orch.ingest_custom_incident(
        title="Active owner CPU spike",
        service="web-03",
        severity="Medium",
        raw_alerts=["cpu_utilization > 96%"],
        raw_logs=["WARN active worker"],
        require_human_approval=True,
        alert_fingerprint=fp,
        idempotency_owner_token=claim_b.owner_token,
    )
    assert complete_reservation(
        fingerprint=fp,
        owner_token=claim_b.owner_token,
        source="ingest",
        incident_id=inc_b["incident_id"],
    ) is True

    conn = sqlite3.connect(str(db_file))
    try:
        assert conn.execute("SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?", (fp,)).fetchone()[0] == 1
    finally:
        conn.close()

    # 9. Retry recovers Worker B's persisted incident; Worker A still cannot overwrite it.
    recovered = claim_fingerprint(fingerprint=fp, source="ingest")
    assert recovered.state == "existing"
    assert recovered.incident is not None and recovered.incident["incident_id"] == inc_b["incident_id"]
    assert (
        complete_reservation(
            fingerprint=fp,
            owner_token=claim_a.owner_token,
            source="ingest",
            incident_id="INC-STALE-A",
        )
        is False
    )

    # 10. Incident-first recovery does not overwrite another worker's active reservation row.
    fp2 = "fp-active-plus-persisted"
    active_claim = claim_fingerprint(fingerprint=fp2, source="webhook", lease_seconds=30.0)
    assert active_claim.state == "claimed" and active_claim.owner_token
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            "INSERT INTO incidents (id, title, service, service_detail, severity, status, assigned_agent, agent_short, opened_at, alert_fingerprint) VALUES ('INC-PRE-2', 'Pre', 'web-03', 'w', 'High', 'Resolved', 'Val', 'v', '2026-01-01T00:02:00+00:00', ?)",
            (fp2,),
        )
        conn.commit()
    finally:
        conn.close()

    rec2 = claim_fingerprint(fingerprint=fp2, source="webhook", check_webhook_delivery=True)
    assert rec2.state == "existing"
    assert rec2.incident is not None and rec2.incident["incident_id"] == "INC-PRE-2"
    conn = sqlite3.connect(str(db_file))
    conn.row_factory = sqlite3.Row
    try:
        row2 = conn.execute("SELECT owner_token, status FROM ingestion_idempotency WHERE fingerprint = ?", (fp2,)).fetchone()
    finally:
        conn.close()
    assert row2["owner_token"] == active_claim.owner_token
    assert row2["status"] == "processing"


def test_stale_worker_mid_flight_recovers_winning_incident_via_api(idem_client, monkeypatch):
    from backend.app.services.idempotency import claim_fingerprint, renew_reservation

    client, _headers, db_file, orchestrator = idem_client
    orig_ingest = orchestrator.ingest_custom_incident
    calls = {"count": 0}
    takeover_done = {"yes": False}

    def stale_then_takeover(*args, **kwargs):
        calls["count"] += 1
        fp = kwargs.get("alert_fingerprint")
        if fp and not takeover_done["yes"]:
            takeover_done["yes"] = True
            # Expire Worker A's lease and let Worker B take over and persist the incident first.
            conn = sqlite3.connect(str(db_file))
            try:
                conn.execute(
                    "UPDATE ingestion_idempotency SET lease_expires_at = ? WHERE fingerprint = ?",
                    (time.time() - 5.0, fp),
                )
                conn.commit()
            finally:
                conn.close()
            claim_b = claim_fingerprint(fingerprint=fp, source="webhook", lease_seconds=30.0)
            assert claim_b.state == "claimed" and claim_b.owner_token
            orig_ingest(*args, **{**kwargs, "idempotency_owner_token": claim_b.owner_token})
        # Worker A now resumes and attempts to persist with its stale owner token.
        return orig_ingest(*args, **kwargs)

    monkeypatch.setattr(orchestrator, "ingest_custom_incident", stale_then_takeover)
    raw = _webhook_body("fp-api-stale-takeover")
    resp = client.post("/api/webhooks/alertmanager", content=raw, headers=_signed_headers(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["deduplicated"] is True
    assert calls["count"] == 1

    conn = sqlite3.connect(str(db_file))
    try:
        inc_cnt = conn.execute(
            "SELECT COUNT(*) FROM incidents WHERE alert_fingerprint = ?",
            (body["fingerprint"],),
        ).fetchone()[0]
    finally:
        conn.close()
    assert inc_cnt == 1
