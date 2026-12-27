"""Unit, orchestration, API, security, and Phase 1 demo tests for Agent 02 (RCA)."""

from datetime import datetime, timezone
from pathlib import Path
import threading
import time
import uuid

from fastapi.testclient import TestClient
import pytest

from agents.core.base import BaseAgent
from agents.core.config import AgentFoundationConfig
from agents.core.context import AgentExecutionContext
from agents.core.contracts import AgentInput, AgentMetadata, AgentOutput
from agents.core.enums import AgentType, ExecutionStatus
from agents.core.exceptions import (
    AgentDisabledError,
    AgentExecutionConflictError,
    AgentExecutionError,
    AgentIncidentNotFoundError,
    AgentInputValidationError,
)
from agents.core.registry import AgentRegistry, initialize_agent_registry
from agents.rca.agent import RootCauseAnalysisAgent
from agents.rca.rules import RCARuleEngine
from agents.rca.schemas import RCAResultPayload
from agents.services.analysis_service import TwoAgentAnalysisService
from agents.services.execution_service import AgentExecutionService, TrustedActor
from backend.app.config import Settings
from backend.app.db.database import db_session


ADMIN_EMAIL = "rca-admin@aegisops.test"
ADMIN_PW = "Falcon-Harbor-Quartz-Passphrase-2026!"
OPERATOR_EMAIL = "rca-operator@aegisops.test"
OPERATOR_PW = "Cedar-Mountain-Signal-Passphrase-2026!"
ANALYST_EMAIL = "rca-analyst@aegisops.test"
ANALYST_PW = "Timber-Valley-Beacon-Passphrase-2026!"
VIEWER_EMAIL = "rca-viewer@aegisops.test"
VIEWER_PW = "Onyx-Meadow-Aurora-Passphrase-2026!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_agent_02_rca.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("EXECUTION_MODE", "DEMO")
    monkeypatch.setenv("AUTH_JWT_SECRET", "test-jwt-secret-aegisops-agent-02-rca-32b")
    monkeypatch.setenv("ALERTMANAGER_WEBHOOK_SECRET", "test-webhook-secret-aegisops")
    monkeypatch.setenv("AGENTS_ENABLED", "true")
    monkeypatch.setenv("TRIAGE_AGENT_ENABLED", "true")
    monkeypatch.setenv("ROOT_CAUSE_ANALYSIS_ENABLED", "true")

    from backend.app.config import settings
    from backend.app.security.rate_limiter import rate_limiter

    monkeypatch.setattr(settings, "database_path", str(db_file))
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "execution_mode", "DEMO")
    monkeypatch.setattr(settings, "auth_jwt_secret", "test-jwt-secret-aegisops-agent-02-rca-32b")
    monkeypatch.setattr(settings, "auth_secret", "test-jwt-secret-aegisops-agent-02-rca-32b")
    monkeypatch.setattr(settings, "alertmanager_webhook_secret", "test-webhook-secret-aegisops")
    monkeypatch.setattr(settings, "webhook_secret", "test-webhook-secret-aegisops")
    monkeypatch.setattr(settings, "agents_enabled", True)
    monkeypatch.setattr(settings, "triage_agent_enabled", True)
    monkeypatch.setattr(settings, "root_cause_analysis_enabled", True)
    monkeypatch.setattr(settings, "agent_execution_timeout_seconds", 30.0)
    monkeypatch.setattr(settings, "agent_max_payload_bytes", 65536)
    monkeypatch.setattr(settings, "argon2_time_cost", 1)
    monkeypatch.setattr(settings, "argon2_memory_cost", 8192)
    monkeypatch.setattr(settings, "argon2_parallelism", 1)
    rate_limiter.clear()

    from backend.app.db.seed import seed_database
    from backend.app.services.user_service import user_service

    seed_database(force=True)
    for name, email, pw, role in (
        ("RCA Admin", ADMIN_EMAIL, ADMIN_PW, "ADMIN"),
        ("RCA Operator", OPERATOR_EMAIL, OPERATOR_PW, "OPERATOR"),
        ("RCA Analyst", ANALYST_EMAIL, ANALYST_PW, "ANALYST"),
        ("RCA Viewer", VIEWER_EMAIL, VIEWER_PW, "VIEWER"),
    ):
        user_service.create_user(
            full_name=name,
            email=email,
            password=pw,
            role=role,
            is_active=True,
            must_change_password=False,
            created_by="pytest_fixture",
        )

    from backend.app.main import app

    with TestClient(app) as c:
        yield c


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _insert_incident(
    incident_id: str,
    title: str,
    description: str,
    service: str = "Application Server",
    severity: str = "High",
    status: str = "Investigating",
) -> None:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO incidents (
                id, title, service, service_detail, severity, status,
                assigned_agent, agent_short, opened_at, opened_relative,
                date_bucket, is_simulated, execution_mode, summary_text,
                pipeline_json, evidence_json, validation_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                incident_id,
                title,
                service,
                service,
                severity,
                status,
                "Triage & Correlation Agent",
                "triage",
                now,
                "just now",
                "24h",
                0,
                "DEMO",
                description,
                "[]",
                "{}",
                "{}",
            ),
        )


def _make_context(incident_id: str = "INC-TEST") -> AgentExecutionContext:
    return AgentExecutionContext.create(
        execution_id=str(uuid.uuid4()),
        request_id=str(uuid.uuid4()),
        correlation_id=str(uuid.uuid4()),
        agent_id="root_cause_analysis",
        incident_id=incident_id,
        actor_id="u-1",
        actor_identity="test@aegisops.test",
        actor_role="OPERATOR",
        timeout_seconds=30.0,
        config_snapshot={"root_cause_analysis_enabled": True},
        source="database",
    )


# ---------------------------------------------------------------------------
# 1. Agent 02 unit tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("title", "description", "expected_category"),
    [
        ("HIGH CPU alert", "Processor utilization spiked to 98% causing CPU saturation", "cpu"),
        ("Memory leak detected", "Worker crashed with out of memory (OOM) event", "memory"),
        ("Disk full warning", "Server reports no space left on device; storage exhausted", "disk"),
        ("Database connection failed", "Multiple database timeout errors reported by API", "database"),
        ("Database connection refused", "Application cannot reach the database instance", "database"),
        ("Network unreachable", "Severe packet loss and network disconnected on eth0", "network"),
        ("Connection timeout", "Client experienced a generic connection timeout", "network"),
        ("DNS failure", "Name resolution failed with NXDOMAIN for internal host", "dns"),
        ("Service unavailable", "Application down returning HTTP 503 after service crashed", "application"),
        ("Authentication failed", "Repeated login failure due to invalid credentials", "authentication"),
        ("Unexpected application behavior", "User reports unusual behavior with no diagnostics", "unknown"),
    ],
)
def test_rule_engine_classifies_all_scenarios(title: str, description: str, expected_category: str):
    engine = RCARuleEngine()
    res = engine.analyze(
        incident_id="INC-UNIT-1",
        title=title,
        description=description,
        service=None,
        severity="High",
    )
    assert res.category == expected_category
    assert res.analysis_method == "rule_based"
    assert res.confidence_type == "heuristic"
    assert res.requires_manual_verification is True
    assert len(res.evidence) >= 1
    assert len(res.recommended_actions) >= 1
    if expected_category == "unknown":
        assert res.confidence == "low"
        assert "insufficient evidence" in res.probable_root_cause.lower()
    else:
        # Single/text-only match without agreeing Agent 01 classification must NOT be 'high'.
        assert res.confidence in ("low", "medium")


def test_rule_engine_word_boundary_prevents_false_oom_match():
    engine = RCARuleEngine()
    res = engine.analyze(
        incident_id="INC-BOUNDARY",
        title="Conference room display flicker",
        description="Classroom screen stopped updating briefly",
    )
    assert res.category == "unknown"
    assert res.confidence == "low"


def test_rule_engine_prefers_specific_database_over_generic_network_timeout():
    engine = RCARuleEngine()
    res = engine.analyze(
        incident_id="INC-DB-TIMEOUT",
        title="Production database connection failure",
        description="Multiple database connection timeout errors are reported.",
        service="Production Database",
        severity="High",
        classification={"category": "DATABASE", "subcategory": "QUERY_TIMEOUT", "classification_status": "CLASSIFIED"},
    )
    assert res.category == "database"
    assert res.confidence == "high"
    assert any("database connection timeout" in e.lower() for e in res.evidence)
    assert any("agent 01 classified" in e.lower() for e in res.evidence)


def test_rule_engine_does_not_let_contradictory_agent01_override_text_evidence():
    engine = RCARuleEngine()
    res = engine.analyze(
        incident_id="INC-CONTRADICT",
        title="High CPU utilization",
        description="CPU utilization reached 98 percent with CPU saturation.",
        classification={"category": "NETWORK", "subcategory": "PACKET_LOSS", "classification_status": "CLASSIFIED"},
    )
    assert res.category == "cpu"
    # Contradictory Agent 01 classification must not elevate confidence to high.
    assert res.confidence != "high"
    assert any("favored cpu" in e.lower() for e in res.evidence)


def test_agent02_executes_with_missing_optional_fields_and_no_fabricated_evidence():
    agent = RootCauseAnalysisAgent()
    ctx = _make_context("INC-MIN")
    inp = AgentInput(
        incident_id="INC-MIN",
        source="manual",
        payload={
            "title": "Unusual behavior",
            "description": "No logs or metrics attached.",
        },
    )
    out = agent.execute(inp, ctx)
    validated = agent.validate_output(out, ctx)
    assert validated.status == ExecutionStatus.SUCCEEDED
    assert validated.agent_id == "root_cause_analysis"
    assert validated.agent_version == "0.1.0"
    assert validated.confidence is None  # Never masquerade heuristic as calibrated probability
    payload = RCAResultPayload.model_validate(validated.result)
    assert payload.category == "unknown"
    assert payload.confidence == "low"
    assert payload.upstream_execution_id is None
    assert payload.upstream_correlated_incident_ids == []
    assert "service" in payload.missing_optional_fields
    assert not any("metric" in e.lower() for e in payload.evidence)
    assert not any("correlated" in e.lower() for e in payload.evidence)


def test_agent02_rejects_failed_upstream_agent01_output():
    agent = RootCauseAnalysisAgent()
    inp = AgentInput(
        incident_id="INC-FAIL-UP",
        source="manual",
        payload={
            "title": "Database down",
            "description": "Database timeout",
            "upstream_output": {"status": "FAILED", "execution_id": str(uuid.uuid4())},
        },
    )
    with pytest.raises(AgentInputValidationError):
        agent.validate_input(inp)


def test_config_and_registry_enablement_and_env_example():
    reg = AgentRegistry()
    initialize_agent_registry(reg)
    assert reg.contains("triage_correlation")
    assert reg.contains("root_cause_analysis")

    meta = reg.get_metadata("root_cause_analysis")
    assert meta.name == "Root Cause Analysis Agent"
    assert meta.agent_type == AgentType.RCA
    assert meta.version == "0.1.0"
    assert meta.foundation_stage is False

    enabled_cfg = AgentFoundationConfig(agents_enabled=True, root_cause_analysis_enabled=True)
    disabled_cfg = AgentFoundationConfig(agents_enabled=True, root_cause_analysis_enabled=False)
    global_off_cfg = AgentFoundationConfig(agents_enabled=False, root_cause_analysis_enabled=True)

    agent = reg.get("root_cause_analysis")
    assert agent.health_check(enabled_cfg).ready is True
    assert agent.health_check(enabled_cfg).status == "healthy"
    assert agent.health_check(disabled_cfg).ready is False
    assert agent.health_check(disabled_cfg).status == "disabled"
    assert agent.health_check(global_off_cfg).ready is False

    assert "root_cause_analysis_enabled" in Settings.model_fields
    env_example = Path(__file__).resolve().parents[1] / ".env.example"
    declared = {
        line.split("=", 1)[0].strip().lower()
        for line in env_example.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#") and "=" in line
    }
    assert "root_cause_analysis_enabled" in declared


# ---------------------------------------------------------------------------
# 2. Orchestration unit/integration tests (failure isolation & concurrency)
# ---------------------------------------------------------------------------


class _FailingAgent(BaseAgent):
    def __init__(self, agent_id: str, agent_type: AgentType, fail_msg: str):
        self._id = agent_id
        self._type = agent_type
        self._fail_msg = fail_msg
        self.call_count = 0

    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id=self._id,
            name=f"Stub {self._id}",
            agent_type=self._type,
            description="Test stub",
            version="0.1.0",
            enabled=True,
            capabilities=["test"],
        )

    def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
        self.call_count += 1
        raise AgentExecutionError(self._fail_msg)


class _SlowSuccessAgent(BaseAgent):
    def __init__(self, agent_id: str, agent_type: AgentType, started_event: threading.Event, release_event: threading.Event):
        self._id = agent_id
        self._type = agent_type
        self._started = started_event
        self._release = release_event

    def get_metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id=self._id,
            name=f"Slow {self._id}",
            agent_type=self._type,
            description="Test slow stub",
            version="0.1.0",
            enabled=True,
            capabilities=["test"],
        )

    def execute(self, agent_input: AgentInput, context: AgentExecutionContext) -> AgentOutput:
        self._started.set()
        self._release.wait(timeout=5.0)
        now = datetime.now(timezone.utc)
        return AgentOutput(
            schema_version="1.0",
            execution_id=context.execution_id,
            agent_id=self._id,
            agent_version="0.1.0",
            incident_id=context.incident_id,
            status=ExecutionStatus.SUCCEEDED,
            result={"ok": True},
            confidence=None,
            warnings=[],
            error=None,
            started_at=context.started_at,
            completed_at=now if now >= context.started_at else context.started_at,
            duration_ms=1,
        )


def test_orchestration_agent01_failure_prevents_agent02_execution(client: TestClient):
    _insert_incident("INC-O-A1FAIL", "DB error", "Database connection failed", "Production Database")
    reg = AgentRegistry()
    a1 = _FailingAgent("triage_correlation", AgentType.TRIAGE, "Simulated Agent 01 boom")
    a2 = _FailingAgent("root_cause_analysis", AgentType.RCA, "Should never run")
    reg.register(a1)
    reg.register(a2)
    exec_svc = AgentExecutionService(registry=reg)
    svc = TwoAgentAnalysisService(registry=reg, execution_service=exec_svc)

    res = svc.run_analysis(
        incident_id="INC-O-A1FAIL",
        actor=TrustedActor(user_id="u1", identity="op@test", role="OPERATOR"),
        config=AgentFoundationConfig(),
    )
    assert res["status"] == "failed"
    assert res["failed_stage"] == "triage_correlation"
    assert res["agent_01"]["status"] == "FAILED"
    assert res["agent_02"] is None
    assert a1.call_count == 1
    assert a2.call_count == 0


def test_orchestration_agent02_failure_preserves_agent01_results(client: TestClient):
    _insert_incident("INC-O-A2FAIL", "High CPU", "CPU utilization reached 98 percent", "Application Server")
    reg = AgentRegistry()
    initialize_agent_registry(reg)
    # Replace only Agent 02 with a failing stub while using the REAL Agent 01.
    reg.clear()
    from agents.triage.agent import TriageCorrelationAgent

    reg.register(TriageCorrelationAgent())
    reg.register(_FailingAgent("root_cause_analysis", AgentType.RCA, "Simulated Agent 02 failure"))
    exec_svc = AgentExecutionService(registry=reg)
    svc = TwoAgentAnalysisService(registry=reg, execution_service=exec_svc)

    res = svc.run_analysis(
        incident_id="INC-O-A2FAIL",
        actor=TrustedActor(user_id="u1", identity="op@test", role="OPERATOR"),
        config=AgentFoundationConfig(),
    )
    assert res["status"] == "partial_failure"
    assert res["failed_stage"] == "root_cause_analysis"
    assert res["retryable"] is True
    assert res["agent_01"]["status"] == "SUCCEEDED"
    assert res["agent_01"]["result"]["classification"] is not None
    assert res["agent_02"]["status"] == "FAILED"

    persisted = svc.get_latest_analysis(
        incident_id="INC-O-A2FAIL",
        actor=TrustedActor(user_id="u1", identity="op@test", role="OPERATOR"),
    )
    assert persisted["status"] == "partial_failure"
    assert persisted["agent_01"]["execution_id"] == res["agent_01"]["execution_id"]


def test_orchestration_disabled_agent_and_nonexistent_incident(client: TestClient):
    _insert_incident("INC-O-DIS", "Disk full", "No space left on device", "Application Server")
    reg = AgentRegistry()
    initialize_agent_registry(reg)
    svc = TwoAgentAnalysisService(registry=reg, execution_service=AgentExecutionService(registry=reg))
    actor = TrustedActor(user_id="u1", identity="op@test", role="OPERATOR")

    with pytest.raises(AgentDisabledError):
        svc.run_analysis(
            incident_id="INC-O-DIS",
            actor=actor,
            config=AgentFoundationConfig(root_cause_analysis_enabled=False),
        )
    with pytest.raises(AgentDisabledError):
        svc.run_analysis(
            incident_id="INC-O-DIS",
            actor=actor,
            config=AgentFoundationConfig(triage_agent_enabled=False),
        )
    with pytest.raises(AgentIncidentNotFoundError):
        svc.run_analysis(
            incident_id="INC-DOES-NOT-EXIST",
            actor=actor,
            config=AgentFoundationConfig(),
        )


def test_orchestration_prevents_duplicate_simultaneous_requests(client: TestClient):
    _insert_incident("INC-O-DUP", "Disk full", "No space left on device", "Application Server")
    started = threading.Event()
    release = threading.Event()
    reg = AgentRegistry()
    reg.register(_SlowSuccessAgent("triage_correlation", AgentType.TRIAGE, started, release))
    reg.register(_SlowSuccessAgent("root_cause_analysis", AgentType.RCA, threading.Event(), release))
    svc = TwoAgentAnalysisService(registry=reg, execution_service=AgentExecutionService(registry=reg))
    actor = TrustedActor(user_id="u1", identity="op@test", role="OPERATOR")

    first_result: dict = {}

    def _run_first():
        first_result["res"] = svc.run_analysis(
            incident_id="INC-O-DUP",
            actor=actor,
            config=AgentFoundationConfig(),
        )

    t = threading.Thread(target=_run_first)
    t.start()
    assert started.wait(timeout=3.0)
    try:
        with pytest.raises(AgentExecutionConflictError):
            svc.run_analysis(
                incident_id="INC-O-DUP",
                actor=actor,
                config=AgentFoundationConfig(),
            )
    finally:
        release.set()
        t.join(timeout=5.0)
    assert first_result["res"]["status"] == "completed"


# ---------------------------------------------------------------------------
# 3. API, security, persistence, and Phase 1 demo scenarios end-to-end
# ---------------------------------------------------------------------------


def test_api_security_and_rbac_for_analysis_endpoints(client: TestClient):
    _insert_incident("INC-SEC-1", "Database timeout", "Database connection timeout", "Production Database")

    # Unauthenticated requests rejected
    assert client.post("/api/incidents/INC-SEC-1/analyze").status_code == 401
    assert client.get("/api/incidents/INC-SEC-1/analysis").status_code == 401

    viewer_headers = _login(client, VIEWER_EMAIL, VIEWER_PW)
    analyst_headers = _login(client, ANALYST_EMAIL, ANALYST_PW)
    operator_headers = _login(client, OPERATOR_EMAIL, OPERATOR_PW)

    # VIEWER and ANALYST cannot trigger analysis
    assert client.post("/api/incidents/INC-SEC-1/analyze", headers=viewer_headers).status_code == 403
    assert client.post("/api/incidents/INC-SEC-1/analyze", headers=analyst_headers).status_code == 403

    # Nonexistent incident -> 404
    assert client.post("/api/incidents/INC-MISSING-999/analyze", headers=operator_headers).status_code == 404
    assert client.get("/api/incidents/INC-MISSING-999/analysis", headers=operator_headers).status_code == 404

    # Invalid whitespace incident_id -> 400
    assert client.post("/api/incidents/INC%20BAD/analyze", headers=operator_headers).status_code == 400

    # OPERATOR triggers analysis -> 200 and persisted
    res = client.post("/api/incidents/INC-SEC-1/analyze", headers=operator_headers)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "completed"
    assert body["agent_01"]["status"] == "SUCCEEDED"
    assert body["agent_02"]["status"] == "SUCCEEDED"
    assert body["agent_02"]["result"]["upstream_execution_id"] == body["agent_01"]["execution_id"]

    # VIEWER receives sanitized read-only summary (raw output payloads remain hidden)
    viewer_get = client.get("/api/incidents/INC-SEC-1/analysis", headers=viewer_headers)
    assert viewer_get.status_code == 200
    vbody = viewer_get.json()
    assert vbody["agent_01"]["sanitized"] is True
    assert vbody["agent_02"]["sanitized"] is True
    assert vbody["agent_01"]["output"] is None
    assert vbody["agent_02"]["output"] is None
    assert vbody["agent_01"]["warnings"] == []
    assert vbody["agent_02"]["result"]["category"] == "database"
    assert vbody["agent_02"]["result"]["probable_root_cause"]
    assert vbody["agent_02"]["result"]["recommended_actions"]


def test_api_disabled_agent_returns_503(client: TestClient, monkeypatch):
    from backend.app.config import settings

    _insert_incident("INC-DIS-API", "High CPU", "CPU utilization reached 98%", "Application Server")
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)
    monkeypatch.setattr(settings, "root_cause_analysis_enabled", False)

    res = client.post("/api/incidents/INC-DIS-API/analyze", headers=admin_headers)
    assert res.status_code == 503
    assert "root_cause_analysis" in res.json()["detail"]


@pytest.mark.parametrize(
    ("inc_id", "title", "desc", "service", "expected_cat", "expected_conf_options"),
    [
        (
            "INC-DEMO-A",
            "Production database connection failure",
            "The production application cannot connect to the database. Multiple database connection timeout errors are reported, and users cannot retrieve application data.",
            "Production Database",
            "database",
            ("medium", "high"),
        ),
        (
            "INC-DEMO-B",
            "Production server high CPU utilization",
            "CPU utilization on the production application server has reached 98 percent. Application response times have increased significantly.",
            "Application Server",
            "cpu",
            ("medium", "high"),
        ),
        (
            "INC-DEMO-C",
            "Application server disk space exhausted",
            "The application server reports no space left on the device. Application logs cannot be written.",
            "Application Server",
            "disk",
            ("medium", "high"),
        ),
        (
            "INC-DEMO-D",
            "Unexpected application behavior",
            "A user reports unusual behavior, but no additional diagnostic information is available.",
            "Application Server",
            "unknown",
            ("low",),
        ),
    ],
)
def test_phase1_demo_scenarios_end_to_end_and_persistence(
    client: TestClient,
    inc_id: str,
    title: str,
    desc: str,
    service: str,
    expected_cat: str,
    expected_conf_options: tuple[str, ...],
):
    _insert_incident(inc_id, title, desc, service, severity="High", status="Investigating")
    admin_headers = _login(client, ADMIN_EMAIL, ADMIN_PW)

    run_res = client.post(f"/api/incidents/{inc_id}/analyze", headers=admin_headers)
    assert run_res.status_code == 200, run_res.text
    data = run_res.json()

    assert data["incident_id"] == inc_id
    assert data["status"] == "completed"
    assert data["correlation_id"]
    assert data["agent_01"]["status"] == "SUCCEEDED"
    assert data["agent_02"]["status"] == "SUCCEEDED"
    assert data["agent_01"]["correlation_id"] == data["agent_02"]["correlation_id"] == data["correlation_id"]

    a2_res = data["agent_02"]["result"]
    assert a2_res["category"] == expected_cat
    assert a2_res["confidence"] in expected_conf_options
    assert a2_res["confidence_type"] == "heuristic"
    assert a2_res["analysis_method"] == "rule_based"
    assert a2_res["requires_manual_verification"] is True
    assert a2_res["upstream_execution_id"] == data["agent_01"]["execution_id"]
    assert len(a2_res["evidence"]) >= 1
    assert len(a2_res["recommended_actions"]) >= 1

    # Persisted retrieval matches exact run (survives page refresh).
    get_res = client.get(f"/api/incidents/{inc_id}/analysis", headers=admin_headers)
    assert get_res.status_code == 200
    persisted = get_res.json()
    assert persisted["status"] == "completed"
    assert persisted["agent_01"]["execution_id"] == data["agent_01"]["execution_id"]
    assert persisted["agent_02"]["execution_id"] == data["agent_02"]["execution_id"]

    # Analysis must NEVER automatically resolve the incident.
    inc_detail = client.get(f"/api/incidents/{inc_id}", headers=admin_headers).json()
    assert inc_detail["status"] == "Investigating"
