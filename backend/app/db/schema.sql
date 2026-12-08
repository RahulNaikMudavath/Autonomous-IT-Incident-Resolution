PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    service TEXT NOT NULL,
    service_detail TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status TEXT NOT NULL CHECK (status IN ('Investigating', 'Awaiting Approval', 'Resolved', 'Rolled Back', 'Escalated')),
    assigned_agent TEXT NOT NULL,
    agent_short TEXT NOT NULL,
    ttr_seconds INTEGER,
    ttr_display TEXT NOT NULL DEFAULT '—',
    opened_at TEXT NOT NULL,
    opened_relative TEXT NOT NULL DEFAULT 'just now',
    date_bucket TEXT NOT NULL DEFAULT '24h' CHECK (date_bucket IN ('24h', '7d', '30d')),
    resolved_at TEXT,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    summary_text TEXT,
    pipeline_json TEXT NOT NULL DEFAULT '[]',
    evidence_json TEXT NOT NULL DEFAULT '{}',
    validation_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    agent_name TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    message TEXT NOT NULL,
    tool_call TEXT NOT NULL,
    tool_output TEXT NOT NULL,
    dot_tone TEXT NOT NULL DEFAULT 'primary'
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    rank INTEGER NOT NULL,
    title TEXT NOT NULL,
    confidence_pct INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS remediation_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    step_order INTEGER NOT NULL,
    title TEXT NOT NULL,
    risk_tier TEXT NOT NULL CHECK (risk_tier IN ('Low', 'Medium', 'High')),
    tool_name TEXT NOT NULL,
    policy_label TEXT NOT NULL,
    rollback_spec TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Auto-Approved', 'Needs Approval', 'Approved', 'Executed', 'Rejected', 'Rolled Back'))
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    step_order INTEGER NOT NULL,
    risk_tier TEXT NOT NULL CHECK (risk_tier IN ('Medium', 'High')),
    agent_short TEXT NOT NULL,
    title TEXT NOT NULL,
    rationale TEXT NOT NULL,
    expected_impact TEXT NOT NULL,
    rollback_plan TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    requested_rel TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Approved', 'Rejected', 'Evidence Requested')),
    decided_by TEXT,
    decision_note TEXT,
    decided_at TEXT
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    permission_scope TEXT NOT NULL,
    permission_tone TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('Healthy', 'Working', 'Idle')),
    tools_json TEXT NOT NULL,
    tasks_count INTEGER NOT NULL DEFAULT 0,
    success_rate REAL NOT NULL DEFAULT 100.0,
    avg_latency_ms INTEGER NOT NULL DEFAULT 250,
    recent_logs_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    agent TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('Evidence', 'Decision', 'Tool Call', 'Approval', 'Outcome')),
    risk_tier TEXT NOT NULL DEFAULT 'Low' CHECK (risk_tier IN ('Low', 'Medium', 'High')),
    details TEXT NOT NULL,
    actor TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('Success', 'Blocked', 'Failed')),
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kb_documents (
    doc_id TEXT PRIMARY KEY,
    category TEXT NOT NULL CHECK (category IN ('Runbook', 'Historical Ticket', 'System Doc')),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    owner TEXT NOT NULL,
    used_in_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    tags_json TEXT NOT NULL DEFAULT '[]',
    steps_json TEXT NOT NULL DEFAULT '[]',
    embedding_json TEXT
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id TEXT PRIMARY KEY,
    scenario_key TEXT NOT NULL,
    target_service TEXT NOT NULL,
    severity TEXT NOT NULL,
    require_approval INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    incident_id TEXT,
    state_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evaluation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    suite_name TEXT NOT NULL,
    scenario_title TEXT NOT NULL,
    category TEXT NOT NULL,
    expected_outcome TEXT NOT NULL,
    actual_outcome TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL,
    duration_display TEXT NOT NULL,
    manual_minutes REAL NOT NULL,
    agentic_minutes REAL NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('Pass', 'Fail', 'Escalated')),
    triage_accurate INTEGER NOT NULL DEFAULT 1,
    remediated INTEGER NOT NULL DEFAULT 1,
    unsafe_blocked INTEGER NOT NULL DEFAULT 0,
    incident_id TEXT NOT NULL DEFAULT 'INC-2041',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    time_label TEXT NOT NULL,
    tone TEXT NOT NULL DEFAULT 'warning' CHECK (tone IN ('warning', 'critical', 'primary')),
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_telemetry (
    service TEXT PRIMARY KEY,
    cpu_pct REAL NOT NULL DEFAULT 32.0,
    disk_pct REAL NOT NULL DEFAULT 58.0,
    error_rate_pct REAL NOT NULL DEFAULT 0.1,
    latency_ms INTEGER NOT NULL DEFAULT 18,
    tls_valid INTEGER NOT NULL DEFAULT 1,
    replica_count INTEGER NOT NULL DEFAULT 4,
    active_alerts_json TEXT NOT NULL DEFAULT '[]',
    recent_logs_json TEXT NOT NULL DEFAULT '[]',
    snapshot_json TEXT,
    updated_at TEXT NOT NULL
);

