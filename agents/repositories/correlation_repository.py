"""Read-only, bounded, scope-safe multi-strategy candidate repository (Step 1.6.1)."""

import logging
from typing import Any, Sequence

from backend.app.db.database import db_session

logger = logging.getLogger(__name__)


def _incident_scope_clause(authorized_scope_id: str, table_alias: str = "i") -> tuple[str, list[Any]]:
    """Enforce scope isolation BEFORE ordering, LIMIT, or candidate counting.

    - For 'default': allow single-scope incidents without fingerprint rows OR with
      authorized_scope_id='default', while strictly excluding any incident that
      has a fingerprint row belonging to a different scope.
    - For non-default scopes: strictly require an authorized fingerprint row.
    """
    if authorized_scope_id == "default":
        return (
            f"NOT EXISTS (SELECT 1 FROM incident_fingerprints fp_x "
            f"WHERE fp_x.incident_id = {table_alias}.id AND fp_x.authorized_scope_id != ?)",
            [authorized_scope_id],
        )
    return (
        f"EXISTS (SELECT 1 FROM incident_fingerprints fp_x "
        f"WHERE fp_x.incident_id = {table_alias}.id AND fp_x.authorized_scope_id = ?)",
        [authorized_scope_id],
    )


class CorrelationCandidateRepository:
    """Retrieves authorized candidate incidents with per-strategy budgets and scope safety."""

    def retrieve_candidates(
        self,
        *,
        exclude_incident_id: str,
        exclude_incident_ids: Sequence[str] = (),
        services: Sequence[str] = (),
        dependency_services: Sequence[str] = (),
        resources: Sequence[str] = (),
        shared_infra_components: Sequence[str] = (),
        error_keywords: Sequence[str] = (),
        authorized_scope_id: str = "default",
        window_start_iso: str | None = None,
        window_end_iso: str | None = None,
        limit: int = 200,
    ) -> tuple[list[dict[str, Any]], bool, list[dict[str, Any]], int, str | None]:
        """Return (candidates, truncated, strategy_statuses, query_count, error_warning).

        Allocates bounded per-strategy budgets so early strategies cannot starve
        high-relevance dependency, shared-infrastructure, or temporal strategies.
        """
        cap = max(1, min(2000, int(limit)))
        excluded = {exclude_incident_id, *exclude_incident_ids}
        seen_ids: set[str] = set()
        ordered_ids: list[str] = []
        strategy_statuses: list[dict[str, Any]] = []
        truncated = False
        query_count = 0

        # Deterministic per-strategy reservation budgets (sum can exceed cap; union capped strictly at cap)
        dep_budget = max(1, int(cap * 0.35))
        infra_budget = max(1, int(cap * 0.25))
        svc_budget = max(1, int(cap * 0.25))
        res_budget = max(1, int(cap * 0.15))
        sig_budget = max(1, int(cap * 0.15))
        temp_budget = max(1, int(cap * 0.30))
        recent_budget = max(1, cap)

        def _collect(rows: Sequence[Any], strategy: str, budget: int, row_truncated: bool = False) -> int:
            nonlocal truncated
            added = 0
            for r in rows:
                iid = str(r["incident_id"] if "incident_id" in r.keys() else r["id"])
                if iid in excluded or iid in seen_ids:
                    continue
                if len(ordered_ids) >= cap:
                    truncated = True
                    break
                if added >= budget:
                    row_truncated = True
                    break
                seen_ids.add(iid)
                ordered_ids.append(iid)
                added += 1
            if row_truncated:
                truncated = True
            status = "TRUNCATED" if row_truncated else ("EXECUTED" if added > 0 else "EMPTY")
            strategy_statuses.append(
                {
                    "strategy": strategy,
                    "status": status,
                    "count": added,
                    "budget": budget,
                    "reason": None if added > 0 else "no_matching_authorized_candidates",
                }
            )
            return added

        def _skip(strategy: str, reason: str, status: str = "SKIPPED") -> None:
            strategy_statuses.append(
                {"strategy": strategy, "status": status, "count": 0, "budget": 0, "reason": reason}
            )

        clean_services = sorted({s.strip().lower() for s in services if s and s.strip()})
        clean_dep_services = sorted(
            {s.strip().lower() for s in dependency_services if s and s.strip()} - set(clean_services)
        )
        clean_resources = sorted({r.strip().lower() for r in resources if r and r.strip()})
        clean_infra = sorted(
            {r.strip().lower() for r in shared_infra_components if r and r.strip()} - set(clean_resources)
        )
        clean_keywords = sorted({k.strip().lower() for k in error_keywords if k and len(k.strip()) >= 3})[:8]

        scope_sql, scope_params = _incident_scope_clause(authorized_scope_id, "i")
        fetch_pad = len(excluded) + 1

        try:
            with db_session() as conn:
                # Helper for bounded temporal SQL clause
                def _fp_time_clause() -> tuple[str, list[Any]]:
                    parts: list[str] = []
                    vals: list[Any] = []
                    if window_start_iso:
                        parts.append("occurrence_timestamp >= ?")
                        vals.append(window_start_iso)
                    if window_end_iso:
                        parts.append("occurrence_timestamp <= ?")
                        vals.append(window_end_iso)
                    if parts:
                        return " AND occurrence_timestamp IS NOT NULL AND " + " AND ".join(parts), vals
                    return "", []

                # 1. Dependency-neighbor services (direct & multi-hop from verified/loaded graph)
                if clean_dep_services:
                    placeholders = ",".join("?" for _ in clean_dep_services)
                    lim = min(cap, dep_budget) + fetch_pad
                    query_count += 1
                    fp_rows = conn.execute(
                        f"""
                        SELECT DISTINCT incident_id FROM incident_fingerprints
                        WHERE authorized_scope_id = ? AND LOWER(service_identity) IN ({placeholders})
                        ORDER BY occurrence_timestamp DESC, incident_id ASC
                        LIMIT ?
                        """,
                        [authorized_scope_id, *clean_dep_services, lim],
                    ).fetchall()
                    # Also cover incidents without backfilled fingerprints (scope-filtered BEFORE limit!)
                    query_count += 1
                    inc_rows = conn.execute(
                        f"""
                        SELECT i.id FROM incidents i
                        WHERE {scope_sql} AND LOWER(i.service) IN ({placeholders})
                        ORDER BY i.opened_at DESC, i.id ASC
                        LIMIT ?
                        """,
                        [*scope_params, *clean_dep_services, lim],
                    ).fetchall()
                    combined = [*fp_rows, *inc_rows]
                    _collect(combined, "dependency_services", dep_budget, row_truncated=len(fp_rows) >= lim or len(inc_rows) >= lim)
                else:
                    _skip("dependency_services", "no_dependency_neighbor_services")

                # 2. Shared infrastructure components (from topology links)
                if clean_infra:
                    placeholders = ",".join("?" for _ in clean_infra)
                    lim = min(cap, infra_budget) + fetch_pad
                    query_count += 1
                    fp_rows = conn.execute(
                        f"""
                        SELECT DISTINCT incident_id FROM incident_fingerprints
                        WHERE authorized_scope_id = ?
                          AND (LOWER(service_identity) IN ({placeholders}) OR LOWER(resource_identity) IN ({placeholders}))
                        ORDER BY occurrence_timestamp DESC, incident_id ASC
                        LIMIT ?
                        """,
                        [authorized_scope_id, *clean_infra, *clean_infra, lim],
                    ).fetchall()
                    query_count += 1
                    inc_rows = conn.execute(
                        f"""
                        SELECT i.id FROM incidents i
                        WHERE {scope_sql} AND LOWER(i.service) IN ({placeholders})
                        ORDER BY i.opened_at DESC, i.id ASC
                        LIMIT ?
                        """,
                        [*scope_params, *clean_infra, lim],
                    ).fetchall()
                    _collect([*fp_rows, *inc_rows], "shared_infrastructure", infra_budget, row_truncated=len(fp_rows) >= lim or len(inc_rows) >= lim)
                else:
                    _skip("shared_infrastructure", "no_shared_infrastructure_peers")

                # 3. Same service (fingerprint + scope-filtered incidents fallback)
                if clean_services:
                    placeholders = ",".join("?" for _ in clean_services)
                    lim = min(cap, svc_budget) + fetch_pad
                    query_count += 1
                    fp_rows = conn.execute(
                        f"""
                        SELECT DISTINCT incident_id FROM incident_fingerprints
                        WHERE authorized_scope_id = ? AND LOWER(service_identity) IN ({placeholders})
                        ORDER BY occurrence_timestamp DESC, incident_id ASC
                        LIMIT ?
                        """,
                        [authorized_scope_id, *clean_services, lim],
                    ).fetchall()
                    query_count += 1
                    inc_rows = conn.execute(
                        f"""
                        SELECT i.id FROM incidents i
                        WHERE {scope_sql} AND LOWER(i.service) IN ({placeholders})
                        ORDER BY i.opened_at DESC, i.id ASC
                        LIMIT ?
                        """,
                        [*scope_params, *clean_services, lim],
                    ).fetchall()
                    _collect([*fp_rows, *inc_rows], "same_service", svc_budget, row_truncated=len(fp_rows) >= lim or len(inc_rows) >= lim)
                else:
                    _skip("same_service", "no_service_identity")

                # 4. Same resource (fingerprint index)
                if clean_resources:
                    placeholders = ",".join("?" for _ in clean_resources)
                    lim = min(cap, res_budget) + fetch_pad
                    query_count += 1
                    fp_rows = conn.execute(
                        f"""
                        SELECT DISTINCT incident_id FROM incident_fingerprints
                        WHERE authorized_scope_id = ? AND LOWER(resource_identity) IN ({placeholders})
                        ORDER BY occurrence_timestamp DESC, incident_id ASC
                        LIMIT ?
                        """,
                        [authorized_scope_id, *clean_resources, lim],
                    ).fetchall()
                    _collect(fp_rows, "same_resource", res_budget, row_truncated=len(fp_rows) >= lim)
                else:
                    _skip("same_resource", "no_resource_identity")

                # 5. Error signature / keyword lookup (parameterized LIKE over scope-filtered incidents)
                if clean_keywords and len(ordered_ids) < cap:
                    like_clauses = " OR ".join(
                        "(LOWER(i.title) LIKE ? OR LOWER(COALESCE(i.summary_text, '')) LIKE ?)"
                        for _ in clean_keywords
                    )
                    like_params: list[Any] = []
                    for kw in clean_keywords:
                        like_val = f"%{kw}%"
                        like_params.extend([like_val, like_val])
                    lim = min(cap, sig_budget) + fetch_pad
                    query_count += 1
                    sig_rows = conn.execute(
                        f"""
                        SELECT i.id FROM incidents i
                        WHERE {scope_sql} AND ({like_clauses})
                        ORDER BY i.opened_at DESC, i.id ASC
                        LIMIT ?
                        """,
                        [*scope_params, *like_params, lim],
                    ).fetchall()
                    _collect(sig_rows, "error_signature", sig_budget, row_truncated=len(sig_rows) >= lim)
                elif not clean_keywords:
                    _skip("error_signature", "no_specific_error_signatures")
                else:
                    _skip("error_signature", "candidate_cap_reached", status="TRUNCATED")
                    truncated = True

                # 6. Temporal window (BOTH lower AND upper bounds enforced!)
                if (window_start_iso or window_end_iso) and len(ordered_ids) < cap:
                    t_sql, t_params = _fp_time_clause()
                    lim = min(cap, temp_budget) + fetch_pad
                    query_count += 1
                    temp_rows = conn.execute(
                        f"""
                        SELECT DISTINCT incident_id FROM incident_fingerprints
                        WHERE authorized_scope_id = ? {t_sql}
                        ORDER BY occurrence_timestamp DESC, incident_id ASC
                        LIMIT ?
                        """,
                        [authorized_scope_id, *t_params, lim],
                    ).fetchall()
                    _collect(temp_rows, "temporal_window", temp_budget, row_truncated=len(temp_rows) >= lim)
                elif not (window_start_iso or window_end_iso):
                    _skip("temporal_window", "missing_occurrence_timestamp")
                else:
                    _skip("temporal_window", "candidate_cap_reached", status="TRUNCATED")
                    truncated = True

                # 7. Bounded recent authorized incidents fallback (respects scope BEFORE ORDER BY / LIMIT)
                remaining = cap - len(ordered_ids)
                if remaining > 0:
                    lim = min(remaining, recent_budget) + fetch_pad
                    query_count += 1
                    rec_rows = conn.execute(
                        f"""
                        SELECT i.id FROM incidents i
                        WHERE {scope_sql}
                        ORDER BY i.opened_at DESC, i.id ASC
                        LIMIT ?
                        """,
                        [*scope_params, lim],
                    ).fetchall()
                    rec_trunc = len(rec_rows) > remaining + len(excluded)
                    _collect(rec_rows, "recent_authorized_bounded", remaining, row_truncated=rec_trunc)
                else:
                    _skip("recent_authorized_bounded", "candidate_cap_reached", status="TRUNCATED")
                    truncated = True

                if not ordered_ids:
                    return [], truncated, strategy_statuses, query_count, None

                # Final hydration query ALSO strictly enforces scope authorization!
                placeholders = ",".join("?" for _ in ordered_ids)
                query_count += 1
                hydrated = conn.execute(
                    f"""
                    SELECT i.*, ? AS authorized_scope_id FROM incidents i
                    WHERE i.id IN ({placeholders}) AND {scope_sql}
                    ORDER BY i.opened_at DESC, i.id ASC
                    """,
                    [authorized_scope_id, *ordered_ids, *scope_params],
                ).fetchall()

            return [dict(r) for r in hydrated], truncated, strategy_statuses, query_count, None
        except Exception as exc:
            logger.warning("CorrelationCandidateRepository failed for scope=%s: %s", authorized_scope_id, type(exc).__name__)
            return (
                [],
                False,
                [{"strategy": "repository", "status": "UNAVAILABLE", "count": 0, "budget": cap, "reason": "repository_unavailable"}],
                query_count,
                "Candidate incident repository is temporarily unavailable; correlation could not retrieve historical incidents.",
            )
