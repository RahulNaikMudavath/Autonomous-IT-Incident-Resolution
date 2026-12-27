"""Repository for scope-isolated service dependency edges (Step 1.6)."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from typing import Any, Sequence
import uuid

from agents.triage.correlation.enums import SourceAvailabilityStatus
from backend.app.db.database import db_session, immediate_tx

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RepositoryLoadResult:
    """Explicit repository load outcome distinguishing empty data from failure."""

    rows: list[dict[str, Any]]
    availability: SourceAvailabilityStatus
    warning: str | None = None
    truncated: bool = False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ServiceDependencyRepository:
    """Parameterized SQLite repository for directed service dependency edges.

    Edge convention: source_service_id -> target_service_id means
    source_service_id DEPENDS ON target_service_id.
    """

    def upsert_dependencies(self, edges: Sequence[dict[str, Any]]) -> int:
        if not edges:
            return 0
        now_iso = _utc_now_iso()
        with immediate_tx() as conn:
            for edge in edges:
                src = str(edge["source_service_id"]).strip().lower()
                tgt = str(edge["target_service_id"]).strip().lower()
                if not src or not tgt or src == tgt:
                    raise ValueError("Dependency edge must have distinct non-empty source and target services.")
                conn.execute(
                    """
                    INSERT INTO service_dependencies (
                        id, scope_id, source_service_id, target_service_id,
                        dependency_type, criticality, environment, verification_status,
                        reliability, evidence_source, valid_from, valid_until,
                        last_verified_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_id, source_service_id, target_service_id, dependency_type)
                    DO UPDATE SET
                        criticality = excluded.criticality,
                        environment = excluded.environment,
                        verification_status = excluded.verification_status,
                        reliability = excluded.reliability,
                        evidence_source = excluded.evidence_source,
                        valid_from = excluded.valid_from,
                        valid_until = excluded.valid_until,
                        last_verified_at = excluded.last_verified_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(edge.get("id") or uuid.uuid4()),
                        str(edge.get("scope_id") or "default"),
                        src,
                        tgt,
                        str(edge.get("dependency_type") or "http_api").strip().lower(),
                        str(edge.get("criticality") or "medium").strip().lower(),
                        str(edge["environment"]).strip().lower() if edge.get("environment") else None,
                        str(edge.get("verification_status") or "REPORTED").strip().upper(),
                        max(0.0, min(1.0, float(edge.get("reliability", 0.8)))),
                        str(edge.get("evidence_source") or "configuration").strip(),
                        edge.get("valid_from"),
                        edge.get("valid_until"),
                        edge.get("last_verified_at"),
                        now_iso,
                        now_iso,
                    ),
                )
        return len(edges)

    def list_dependencies(
        self,
        *,
        scope_id: str = "default",
        environment: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        cap = max(1, min(5000, int(limit)))
        clauses = ["scope_id = ?"]
        params: list[Any] = [scope_id]
        if environment:
            clauses.append("(environment IS NULL OR LOWER(environment) = LOWER(?))")
            params.append(environment.strip())
        where_sql = " AND ".join(clauses)
        with db_session() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM service_dependencies
                WHERE {where_sql}
                ORDER BY source_service_id ASC, target_service_id ASC, dependency_type ASC
                LIMIT ?
                """,
                [*params, cap],
            ).fetchall()
        return [dict(r) for r in rows]

    def load_dependencies_status(
        self,
        *,
        scope_id: str = "default",
        environment: str | None = None,
        limit: int = 1000,
    ) -> RepositoryLoadResult:
        """Load service dependencies with explicit availability status (never swallows failures)."""
        cap = max(1, min(5000, int(limit)))
        try:
            rows = self.list_dependencies(scope_id=scope_id, environment=environment, limit=cap + 1)
        except Exception as exc:
            logger.warning("ServiceDependencyRepository unavailable for scope=%s: %s", scope_id, type(exc).__name__)
            return RepositoryLoadResult(
                rows=[],
                availability=SourceAvailabilityStatus.UNAVAILABLE,
                warning="Service dependency repository is temporarily unavailable; dependency evidence could not be loaded.",
            )
        truncated = len(rows) > cap
        trimmed = rows[:cap]
        if not trimmed:
            return RepositoryLoadResult(
                rows=[],
                availability=SourceAvailabilityStatus.EMPTY,
                warning="No service dependency edges are configured for the authorized scope.",
            )
        return RepositoryLoadResult(
            rows=trimmed,
            availability=SourceAvailabilityStatus.PARTIAL if truncated else SourceAvailabilityStatus.LOADED,
            warning=(
                f"Service dependency load hit limit ({cap}); graph may be incomplete."
                if truncated
                else None
            ),
            truncated=truncated,
        )

    def has_edges(self, *, scope_id: str = "default") -> bool:
        with db_session() as conn:
            row = conn.execute(
                "SELECT 1 FROM service_dependencies WHERE scope_id = ? LIMIT 1",
                (scope_id,),
            ).fetchone()
        return row is not None
