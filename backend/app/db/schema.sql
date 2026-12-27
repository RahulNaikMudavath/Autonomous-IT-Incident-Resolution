PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    service TEXT NOT NULL,
    service_detail TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status TEXT NOT NULL CHECK (status IN ('Investigating', 'Awaiting Approval', 'Approved', 'Executing', 'Validating', 'Resolved', 'Rolled Back', 'Escalated', 'Failed')),
    assigned_agent TEXT NOT NULL,
    agent_short TEXT NOT NULL,
    ttr_seconds INTEGER,
    ttr_display TEXT NOT NULL DEFAULT '—',
    opened_at TEXT NOT NULL,
    opened_relative TEXT NOT NULL DEFAULT 'just now',
    date_bucket TEXT NOT NULL DEFAULT '24h' CHECK (date_bucket IN ('24h', '7d', '30d')),
    resolved_at TEXT,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    execution_mode TEXT NOT NULL DEFAULT 'DEMO',
    alert_fingerprint TEXT,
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
    status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Auto-Approved', 'Needs Approval', 'Approved', 'Executing', 'Executed', 'Rejected', 'Rolled Back', 'Failed', 'Skipped'))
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

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('ADMIN', 'OPERATOR', 'ANALYST', 'VIEWER')),
    is_active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    last_login_at TEXT,
    password_changed_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    created_by TEXT
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role_active ON users(role, is_active);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash TEXT NOT NULL,
    token_family_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT,
    revoke_reason TEXT,
    ip_address TEXT,
    user_agent TEXT
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_family ON auth_sessions(token_family_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_rt_hash ON auth_sessions(refresh_token_hash);

CREATE TABLE IF NOT EXISTS auth_token_history (
    token_hash TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES auth_sessions(id) ON DELETE CASCADE,
    token_family_id TEXT NOT NULL,
    used_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_token_history_family ON auth_token_history(token_family_id);

CREATE TABLE IF NOT EXISTS auth_refresh_inflight (
    token_hash TEXT PRIMARY KEY,
    owner_token TEXT NOT NULL,
    expires_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reset_tokens_user ON password_reset_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_reset_tokens_hash ON password_reset_tokens(token_hash);

CREATE TABLE IF NOT EXISTS incident_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status TEXT NOT NULL,
    actor TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    fingerprint TEXT PRIMARY KEY,
    receiver TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    alert_status TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ingestion_idempotency (
    fingerprint TEXT PRIMARY KEY,
    owner_token TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('ingest', 'webhook')),
    status TEXT NOT NULL CHECK (status IN ('processing', 'completed')),
    incident_id TEXT,
    lease_expires_at REAL NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    migration_name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_executions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    agent_version TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE RESTRICT,
    request_id TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    idempotency_key TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED')),
    requested_by TEXT NOT NULL,
    requested_by_id TEXT,
    requested_by_role TEXT,
    input_data TEXT NOT NULL DEFAULT '{}',
    output_data TEXT,
    error_code TEXT,
    error_message TEXT,
    started_at TEXT,
    completed_at TEXT,
    duration_ms INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_executions_agent_id ON agent_executions(agent_id);
CREATE INDEX IF NOT EXISTS idx_agent_executions_incident_id ON agent_executions(incident_id);
CREATE INDEX IF NOT EXISTS idx_agent_executions_status ON agent_executions(status);
CREATE INDEX IF NOT EXISTS idx_agent_executions_correlation_id ON agent_executions(correlation_id);
CREATE INDEX IF NOT EXISTS idx_agent_executions_created_at ON agent_executions(created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_executions_idempotency_scope
    ON agent_executions(agent_id, incident_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND TRIM(idempotency_key) != '';

CREATE TABLE IF NOT EXISTS incident_fingerprints (
    id TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    authorized_scope_id TEXT NOT NULL DEFAULT 'default',
    fingerprint_type TEXT NOT NULL CHECK (fingerprint_type IN ('source_event', 'alert_condition', 'incident_signature', 'occurrence')),
    fingerprint_version TEXT NOT NULL,
    fingerprint_hash TEXT NOT NULL,
    fingerprint_completeness REAL NOT NULL DEFAULT 0.0,
    identity_provenance TEXT NOT NULL DEFAULT 'unknown',
    source_system TEXT,
    source_integration_id TEXT,
    environment TEXT,
    service_identity TEXT,
    resource_identity TEXT,
    occurrence_timestamp TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(incident_id, authorized_scope_id, fingerprint_type, fingerprint_version)
);

CREATE INDEX IF NOT EXISTS idx_incident_fp_lookup ON incident_fingerprints(fingerprint_type, fingerprint_version, fingerprint_hash);
CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_hash ON incident_fingerprints(authorized_scope_id, fingerprint_hash);
CREATE INDEX IF NOT EXISTS idx_incident_fp_incident_id ON incident_fingerprints(incident_id);
CREATE INDEX IF NOT EXISTS idx_incident_fp_env_ts ON incident_fingerprints(environment, occurrence_timestamp);
CREATE INDEX IF NOT EXISTS idx_incident_fp_service_ts ON incident_fingerprints(service_identity, occurrence_timestamp);
CREATE INDEX IF NOT EXISTS idx_incident_fp_resource_ts ON incident_fingerprints(resource_identity, occurrence_timestamp);

CREATE TABLE IF NOT EXISTS service_dependencies (
    id TEXT PRIMARY KEY,
    scope_id TEXT NOT NULL DEFAULT 'default',
    source_service_id TEXT NOT NULL,
    target_service_id TEXT NOT NULL,
    dependency_type TEXT NOT NULL DEFAULT 'http_api',
    criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    environment TEXT,
    verification_status TEXT NOT NULL DEFAULT 'REPORTED' CHECK (verification_status IN ('VERIFIED', 'REPORTED', 'INFERRED', 'UNKNOWN')),
    reliability REAL NOT NULL DEFAULT 0.8 CHECK (reliability >= 0.0 AND reliability <= 1.0),
    evidence_source TEXT NOT NULL DEFAULT 'configuration',
    valid_from TEXT,
    valid_until TEXT,
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (source_service_id != target_service_id),
    UNIQUE(scope_id, source_service_id, target_service_id, dependency_type)
);

CREATE INDEX IF NOT EXISTS idx_svc_dep_scope_src ON service_dependencies(scope_id, source_service_id);
CREATE INDEX IF NOT EXISTS idx_svc_dep_scope_tgt ON service_dependencies(scope_id, target_service_id);
CREATE INDEX IF NOT EXISTS idx_svc_dep_env ON service_dependencies(scope_id, environment);

CREATE TABLE IF NOT EXISTS infrastructure_relationships (
    id TEXT PRIMARY KEY,
    scope_id TEXT NOT NULL DEFAULT 'default',
    source_resource_id TEXT NOT NULL,
    target_resource_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    environment TEXT,
    verification_status TEXT NOT NULL DEFAULT 'REPORTED' CHECK (verification_status IN ('VERIFIED', 'REPORTED', 'INFERRED', 'UNKNOWN')),
    reliability REAL NOT NULL DEFAULT 0.8 CHECK (reliability >= 0.0 AND reliability <= 1.0),
    evidence_source TEXT NOT NULL DEFAULT 'topology',
    last_verified_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (source_resource_id != target_resource_id),
    UNIQUE(scope_id, source_resource_id, target_resource_id, relationship_type)
);

CREATE INDEX IF NOT EXISTS idx_infra_rel_scope_src ON infrastructure_relationships(scope_id, source_resource_id);
CREATE INDEX IF NOT EXISTS idx_infra_rel_scope_tgt ON infrastructure_relationships(scope_id, target_resource_id);
CREATE INDEX IF NOT EXISTS idx_infra_rel_type ON infrastructure_relationships(scope_id, relationship_type);

-- Migration v9: composite indexes for bounded, scope-safe correlation retrieval
CREATE INDEX IF NOT EXISTS idx_incidents_opened_at_id ON incidents(opened_at DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_incidents_service_opened_at ON incidents(LOWER(service), opened_at DESC);
CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_svc_ts ON incident_fingerprints(authorized_scope_id, LOWER(service_identity), occurrence_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_res_ts ON incident_fingerprints(authorized_scope_id, LOWER(resource_identity), occurrence_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_ts ON incident_fingerprints(authorized_scope_id, occurrence_timestamp DESC);

