from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
import uuid

logger = logging.getLogger(__name__)


SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schema.sql"


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def _table_sql(conn: sqlite3.Connection, table_name: str) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return (row["sql"] or "") if row else ""


def _column_names(conn: sqlite3.Connection, table_name: str) -> set[str]:
    if not _table_exists(conn, table_name):
        return set()
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}


def _migrate_schema_migrations_table(conn: sqlite3.Connection) -> None:
    """Ensure schema_migrations uses version, migration_name, applied_at without losing history."""
    if not _table_exists(conn, "schema_migrations"):
        conn.execute(
            """
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                migration_name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        return

    cols = _column_names(conn, "schema_migrations")
    if "migration_name" in cols:
        return

    conn.execute("DROP TABLE IF EXISTS schema_migrations_migrated")
    conn.execute(
        """
        CREATE TABLE schema_migrations_migrated (
            version INTEGER PRIMARY KEY,
            migration_name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    name_col = "name" if "name" in cols else "'baseline_schema'"
    conn.execute(
        f"""
        INSERT INTO schema_migrations_migrated (version, migration_name, applied_at)
        SELECT version, {name_col}, applied_at FROM schema_migrations
        """
    )
    conn.execute("DROP TABLE schema_migrations")
    conn.execute("ALTER TABLE schema_migrations_migrated RENAME TO schema_migrations")


def _migrate_incidents_non_destructive(conn: sqlite3.Connection) -> None:
    """Upgrade incidents table constraints and columns in-place without dropping incident history."""
    if not _table_exists(conn, "incidents"):
        return
    cols = _column_names(conn, "incidents")
    ddl = _table_sql(conn, "incidents")
    needs_rebuild = (
        "'Executing'" not in ddl
        or "'Validating'" not in ddl
        or "'Approved'" not in ddl
        or "'Failed'" not in ddl
        or "date_bucket" not in cols
        or "execution_mode" not in cols
        or "alert_fingerprint" not in cols
    )
    if not needs_rebuild:
        return

    conn.execute("DROP TABLE IF EXISTS incidents_migrated")
    conn.execute(
        """
        CREATE TABLE incidents_migrated (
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
        )
        """
    )
    opened_rel_expr = "opened_relative" if "opened_relative" in cols else "'just now'"
    date_bucket_expr = "date_bucket" if "date_bucket" in cols else "'24h'"
    exec_mode_expr = "execution_mode" if "execution_mode" in cols else "'DEMO'"
    fp_expr = "alert_fingerprint" if "alert_fingerprint" in cols else "NULL"
    conn.execute(
        f"""
        INSERT INTO incidents_migrated (
            id, title, service, service_detail, severity, status, assigned_agent, agent_short,
            ttr_seconds, ttr_display, opened_at, opened_relative, date_bucket, resolved_at,
            is_simulated, execution_mode, alert_fingerprint, summary_text, pipeline_json,
            evidence_json, validation_json
        )
        SELECT
            id, title, service, service_detail, severity, status, assigned_agent, agent_short,
            ttr_seconds, ttr_display, opened_at, {opened_rel_expr}, {date_bucket_expr}, resolved_at,
            is_simulated, {exec_mode_expr}, {fp_expr}, summary_text, pipeline_json,
            evidence_json, validation_json
        FROM incidents
        """
    )
    conn.execute("DROP TABLE incidents")
    conn.execute("ALTER TABLE incidents_migrated RENAME TO incidents")


def _migrate_remediation_steps_non_destructive(conn: sqlite3.Connection) -> None:
    if not _table_exists(conn, "remediation_steps"):
        return
    ddl = _table_sql(conn, "remediation_steps")
    if "'Failed'" in ddl and "'Skipped'" in ddl and "'Executing'" in ddl:
        return

    conn.execute("DROP TABLE IF EXISTS remediation_steps_migrated")
    conn.execute(
        """
        CREATE TABLE remediation_steps_migrated (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
            step_order INTEGER NOT NULL,
            title TEXT NOT NULL,
            risk_tier TEXT NOT NULL CHECK (risk_tier IN ('Low', 'Medium', 'High')),
            tool_name TEXT NOT NULL,
            policy_label TEXT NOT NULL,
            rollback_spec TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Auto-Approved', 'Needs Approval', 'Approved', 'Executing', 'Executed', 'Rejected', 'Rolled Back', 'Failed', 'Skipped'))
        )
        """
    )
    conn.execute(
        """
        INSERT INTO remediation_steps_migrated (
            id, incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status
        )
        SELECT id, incident_id, step_order, title, risk_tier, tool_name, policy_label, rollback_spec, status
        FROM remediation_steps
        """
    )
    conn.execute("DROP TABLE remediation_steps")
    conn.execute("ALTER TABLE remediation_steps_migrated RENAME TO remediation_steps")


def _migrate_users_to_phase2(conn: sqlite3.Connection) -> None:
    """Upgrade Phase 1 username-keyed users table non-destructively into Phase 2.1 enterprise schema."""
    if not _table_exists(conn, "users"):
        return
    cols = _column_names(conn, "users")
    if {"id", "full_name", "email", "must_change_password", "failed_login_attempts", "locked_until"}.issubset(cols):
        return

    now_iso = _now_utc()
    legacy_rows = conn.execute("SELECT * FROM users").fetchall()

    conn.execute("DROP TABLE IF EXISTS users_migrated")
    conn.execute(
        """
        CREATE TABLE users_migrated (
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
        )
        """
    )
    for row in legacy_rows:
        row_d = dict(row)
        username = str(row_d.get("username") or "").strip().lower()
        email = str(row_d.get("email") or "").strip().lower()
        is_synthetic_legacy = not email
        if is_synthetic_legacy:
            email = f"{username or uuid.uuid4().hex[:8]}@legacy.aegisops.invalid"
        full_name = str(row_d.get("full_name") or row_d.get("display_name") or username or "Migrated Account")
        raw_role = str(row_d.get("role") or "VIEWER").strip().upper()
        role = raw_role if raw_role in ("ADMIN", "OPERATOR", "ANALYST", "VIEWER") else "VIEWER"
        # Legacy Phase 1 placeholder accounts without real emails are deactivated so they cannot grant access.
        is_active = 0 if is_synthetic_legacy else int(row_d.get("is_active", 1))
        created_at = str(row_d.get("created_at") or now_iso)
        conn.execute(
            """
            INSERT INTO users_migrated (
                id, full_name, email, password_hash, role, is_active, must_change_password,
                failed_login_attempts, locked_until, last_login_at, password_changed_at,
                created_at, updated_at, created_by
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, ?, ?, 'migration_v4')
            """,
            (
                str(row_d.get("id") or uuid.uuid4()),
                full_name,
                email,
                str(row_d.get("password_hash") or "!migrated-disabled"),
                role,
                is_active,
                1 if is_synthetic_legacy else 0,
                created_at,
                created_at,
                now_iso,
            ),
        )
    conn.execute("DROP TABLE users")
    conn.execute("ALTER TABLE users_migrated RENAME TO users")


def _migrate_idempotency_constraints(conn: sqlite3.Connection) -> None:
    """Create ingestion_idempotency table and enforce unique non-empty alert_fingerprint when duplicate-free."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ingestion_idempotency (
            fingerprint TEXT PRIMARY KEY,
            owner_token TEXT NOT NULL,
            source TEXT NOT NULL CHECK (source IN ('ingest', 'webhook')),
            status TEXT NOT NULL CHECK (status IN ('processing', 'completed')),
            incident_id TEXT,
            lease_expires_at REAL NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    if not _table_exists(conn, "incidents"):
        return
    cols = _column_names(conn, "incidents")
    if "alert_fingerprint" not in cols:
        return
    dups = conn.execute(
        """
        SELECT alert_fingerprint, COUNT(*) AS cnt
        FROM incidents
        WHERE alert_fingerprint IS NOT NULL AND TRIM(alert_fingerprint) != ''
        GROUP BY alert_fingerprint
        HAVING COUNT(*) > 1
        """
    ).fetchall()
    if dups:
        logger.warning(
            "Skipping unique index idx_incidents_alert_fingerprint_unique: found %d duplicate alert_fingerprint value(s); existing data preserved.",
            len(dups),
        )
        return
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_alert_fingerprint_unique
        ON incidents (alert_fingerprint)
        WHERE alert_fingerprint IS NOT NULL AND TRIM(alert_fingerprint) != ''
        """
    )


def _migrate_agent_executions_table(conn: sqlite3.Connection) -> None:
    """Create agent_executions table and indexes non-destructively for the shared agent foundation."""
    conn.execute(
        """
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
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_executions_agent_id ON agent_executions(agent_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_executions_incident_id ON agent_executions(incident_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_executions_status ON agent_executions(status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_executions_correlation_id ON agent_executions(correlation_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_agent_executions_created_at ON agent_executions(created_at)")
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_executions_idempotency_scope
        ON agent_executions(agent_id, incident_id, idempotency_key)
        WHERE idempotency_key IS NOT NULL AND TRIM(idempotency_key) != ''
        """
    )


def rollback_agent_executions_migration(conn: sqlite3.Connection) -> None:
    """Rollback helper for migration v6 (use only in non-production environments)."""
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_idempotency_scope")
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_created_at")
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_correlation_id")
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_status")
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_incident_id")
    conn.execute("DROP INDEX IF EXISTS idx_agent_executions_agent_id")
    conn.execute("DROP TABLE IF EXISTS agent_executions")
    conn.execute("DELETE FROM schema_migrations WHERE version = 6")


def _migrate_incident_fingerprints_table(conn: sqlite3.Connection) -> None:
    """Create incident_fingerprints table and indexes non-destructively (migration v7)."""
    conn.execute(
        """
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
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_lookup ON incident_fingerprints(fingerprint_type, fingerprint_version, fingerprint_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_hash ON incident_fingerprints(authorized_scope_id, fingerprint_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_incident_id ON incident_fingerprints(incident_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_env_ts ON incident_fingerprints(environment, occurrence_timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_service_ts ON incident_fingerprints(service_identity, occurrence_timestamp)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_resource_ts ON incident_fingerprints(resource_identity, occurrence_timestamp)")


def rollback_incident_fingerprints_migration(conn: sqlite3.Connection) -> None:
    """Rollback helper for migration v7 (use only in non-production environments)."""
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_resource_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_service_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_env_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_incident_id")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_scope_hash")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_lookup")
    conn.execute("DROP TABLE IF EXISTS incident_fingerprints")
    conn.execute("DELETE FROM schema_migrations WHERE version = 7")


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split a SQL script into individual statements without triggering executescript()'s implicit commit."""
    statements: list[str] = []
    buffer: list[str] = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        buffer.append(line)
        candidate = "\n".join(buffer)
        if sqlite3.complete_statement(candidate):
            stmt = candidate.strip()
            if stmt and stmt.upper().rstrip(";").strip() != "PRAGMA FOREIGN_KEYS = ON":
                statements.append(stmt)
            buffer.clear()
    leftover = "\n".join(buffer).strip()
    if leftover and leftover.upper().rstrip(";").strip() != "PRAGMA FOREIGN_KEYS = ON":
        statements.append(leftover)
    return statements


def _migrate_correlation_topology_tables(conn: sqlite3.Connection) -> None:
    """Create optional service_dependencies and infrastructure_relationships tables (v8)."""
    conn.execute(
        """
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
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_svc_dep_scope_src ON service_dependencies(scope_id, source_service_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_svc_dep_scope_tgt ON service_dependencies(scope_id, target_service_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_svc_dep_env ON service_dependencies(scope_id, environment)")
    conn.execute(
        """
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
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_infra_rel_scope_src ON infrastructure_relationships(scope_id, source_resource_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_infra_rel_scope_tgt ON infrastructure_relationships(scope_id, target_resource_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_infra_rel_type ON infrastructure_relationships(scope_id, relationship_type)")


def rollback_correlation_topology_migration(conn: sqlite3.Connection) -> None:
    """Rollback helper for migration v8 (non-production use only)."""
    conn.execute("DROP INDEX IF EXISTS idx_infra_rel_type")
    conn.execute("DROP INDEX IF EXISTS idx_infra_rel_scope_tgt")
    conn.execute("DROP INDEX IF EXISTS idx_infra_rel_scope_src")
    conn.execute("DROP TABLE IF EXISTS infrastructure_relationships")
    conn.execute("DROP INDEX IF EXISTS idx_svc_dep_env")
    conn.execute("DROP INDEX IF EXISTS idx_svc_dep_scope_tgt")
    conn.execute("DROP INDEX IF EXISTS idx_svc_dep_scope_src")
    conn.execute("DROP TABLE IF EXISTS service_dependencies")
    conn.execute("DELETE FROM schema_migrations WHERE version = 8")


def _migrate_correlation_query_indexes(conn: sqlite3.Connection) -> None:
    """Add composite indexes for bounded, scope-safe correlation retrieval (v9)."""
    if _table_exists(conn, "incidents"):
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_opened_at_id ON incidents(opened_at DESC, id ASC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_service_opened_at ON incidents(LOWER(service), opened_at DESC)")
    if _table_exists(conn, "incident_fingerprints"):
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_svc_ts ON incident_fingerprints(authorized_scope_id, LOWER(service_identity), occurrence_timestamp DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_res_ts ON incident_fingerprints(authorized_scope_id, LOWER(resource_identity), occurrence_timestamp DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incident_fp_scope_ts ON incident_fingerprints(authorized_scope_id, occurrence_timestamp DESC)")


def rollback_correlation_indexes_migration(conn: sqlite3.Connection) -> None:
    """Rollback helper for migration v9 (non-production use only)."""
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_scope_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_scope_res_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incident_fp_scope_svc_ts")
    conn.execute("DROP INDEX IF EXISTS idx_incidents_service_opened_at")
    conn.execute("DROP INDEX IF EXISTS idx_incidents_opened_at_id")
    conn.execute("DELETE FROM schema_migrations WHERE version = 9")


def run_all_migrations(conn: sqlite3.Connection) -> None:
    """Apply all schema definitions and idempotent versioned migrations atomically."""
    if conn.in_transaction:
        conn.commit()
    prev_isolation = conn.isolation_level
    prev_fk = int(conn.execute("PRAGMA foreign_keys;").fetchone()[0])
    conn.isolation_level = None
    conn.execute("PRAGMA foreign_keys = OFF;")
    try:
        conn.execute("BEGIN IMMEDIATE;")
        _migrate_schema_migrations_table(conn)
        _migrate_incidents_non_destructive(conn)
        _migrate_remediation_steps_non_destructive(conn)
        _migrate_users_to_phase2(conn)

        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        for stmt in _split_sql_statements(schema_sql):
            conn.execute(stmt)

        applied = {
            r["version"]
            for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        migrations = [
            (1, "baseline_schema", lambda _c: None),
            (2, "incidents_workflow_states_and_execution_mode", _migrate_incidents_non_destructive),
            (3, "remediation_steps_failure_states", _migrate_remediation_steps_non_destructive),
            (4, "enterprise_auth_users_sessions_reset_tokens", _migrate_users_to_phase2),
            (5, "ingestion_idempotency_and_unique_fingerprint", _migrate_idempotency_constraints),
            (6, "agent_executions_foundation", _migrate_agent_executions_table),
            (7, "incident_fingerprints_deduplication", _migrate_incident_fingerprints_table),
            (8, "correlation_topology_and_dependencies", _migrate_correlation_topology_tables),
            (9, "correlation_query_indexes", _migrate_correlation_query_indexes),
        ]
        for version, migration_name, fn in migrations:
            if version not in applied:
                fn(conn)
                conn.execute(
                    "INSERT OR IGNORE INTO schema_migrations (version, migration_name, applied_at) VALUES (?, ?, ?)",
                    (version, migration_name, _now_utc()),
                )

        fk_violations = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_violations:
            raise sqlite3.IntegrityError(
                f"Foreign key consistency check failed after migration: {[tuple(r) for r in fk_violations]}"
            )
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        conn.execute(f"PRAGMA foreign_keys = {'ON' if prev_fk else 'OFF'};")
        conn.isolation_level = prev_isolation
