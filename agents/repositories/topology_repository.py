"""Repository for scope-isolated infrastructure topology relationships (Step 1.6)."""

from datetime import datetime, timezone
import logging
from typing import Any, Sequence
import uuid

from agents.repositories.dependency_repository import RepositoryLoadResult
from agents.triage.correlation.enums import SourceAvailabilityStatus
from backend.app.db.database import db_session, immediate_tx

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class InfrastructureTopologyRepository:
    """Parameterized SQLite repository for verified/reported topology links."""

    def upsert_relationships(self, links: Sequence[dict[str, Any]]) -> int:
        if not links:
            return 0
        now_iso = _utc_now_iso()
        with immediate_tx() as conn:
            for link in links:
                src = str(link["source_resource_id"]).strip().lower()
                tgt = str(link["target_resource_id"]).strip().lower()
                if not src or not tgt or src == tgt:
                    raise ValueError("Topology relationship must have distinct non-empty endpoints.")
                conn.execute(
                    """
                    INSERT INTO infrastructure_relationships (
                        id, scope_id, source_resource_id, target_resource_id,
                        relationship_type, environment, verification_status,
                        reliability, evidence_source, last_verified_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_id, source_resource_id, target_resource_id, relationship_type)
                    DO UPDATE SET
                        environment = excluded.environment,
                        verification_status = excluded.verification_status,
                        reliability = excluded.reliability,
                        evidence_source = excluded.evidence_source,
                        last_verified_at = excluded.last_verified_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        str(link.get("id") or uuid.uuid4()),
                        str(link.get("scope_id") or "default"),
                        src,
                        tgt,
                        str(link.get("relationship_type") or "runs_on").strip().lower(),
                        str(link["environment"]).strip().lower() if link.get("environment") else None,
                        str(link.get("verification_status") or "REPORTED").strip().upper(),
                        max(0.0, min(1.0, float(link.get("reliability", 0.8)))),
                        str(link.get("evidence_source") or "topology").strip(),
                        link.get("last_verified_at"),
                        now_iso,
                        now_iso,
                    ),
                )
        return len(links)

    def list_relationships(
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
                SELECT * FROM infrastructure_relationships
                WHERE {where_sql}
                ORDER BY source_resource_id ASC, target_resource_id ASC, relationship_type ASC
                LIMIT ?
                """,
                [*params, cap],
            ).fetchall()
        return [dict(r) for r in rows]

    def load_relationships_status(
        self,
        *,
        scope_id: str = "default",
        environment: str | None = None,
        limit: int = 1000,
    ) -> RepositoryLoadResult:
        """Load infrastructure topology links with explicit availability status."""
        cap = max(1, min(5000, int(limit)))
        try:
            rows = self.list_relationships(scope_id=scope_id, environment=environment, limit=cap + 1)
        except Exception as exc:
            logger.warning("InfrastructureTopologyRepository unavailable for scope=%s: %s", scope_id, type(exc).__name__)
            return RepositoryLoadResult(
                rows=[],
                availability=SourceAvailabilityStatus.UNAVAILABLE,
                warning="Infrastructure topology repository is temporarily unavailable; topology evidence could not be loaded.",
            )
        truncated = len(rows) > cap
        trimmed = rows[:cap]
        if not trimmed:
            return RepositoryLoadResult(
                rows=[],
                availability=SourceAvailabilityStatus.EMPTY,
                warning="No infrastructure topology relationships are configured for the authorized scope.",
            )
        return RepositoryLoadResult(
            rows=trimmed,
            availability=SourceAvailabilityStatus.PARTIAL if truncated else SourceAvailabilityStatus.LOADED,
            warning=(
                f"Infrastructure topology load hit limit ({cap}); topology may be incomplete."
                if truncated
                else None
            ),
            truncated=truncated,
        )

    def has_relationships(self, *, scope_id: str = "default") -> bool:
        with db_session() as conn:
            row = conn.execute(
                "SELECT 1 FROM infrastructure_relationships WHERE scope_id = ? LIMIT 1",
                (scope_id,),
            ).fetchone()
        return row is not None
