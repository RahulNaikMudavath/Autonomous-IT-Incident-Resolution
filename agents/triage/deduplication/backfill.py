"""Idempotent batched CLI backfill utility for historical incident_fingerprints.

Usage:
    python -m agents.triage.deduplication.backfill --dry-run
    python -m agents.triage.deduplication.backfill --batch-size 100
"""

import argparse
import json
from typing import Any

from agents.repositories.fingerprint_repository import IncidentFingerprintRepository
from agents.triage.deduplication.engine import _candidate_row_to_normalized
from agents.triage.deduplication.fingerprint import (
    fingerprint_bundle_to_rows,
    generate_fingerprints,
)
from agents.triage.deduplication.schemas import FINGERPRINT_VERSION


def backfill_fingerprints(
    *,
    repository: IncidentFingerprintRepository | None = None,
    authorized_scope_id: str = "default",
    fingerprint_version: str = FINGERPRINT_VERSION,
    batch_size: int = 100,
    dry_run: bool = False,
) -> dict[str, Any]:
    repo = repository if repository is not None else IncidentFingerprintRepository()
    step = max(1, min(1000, int(batch_size)))
    offset = 0
    processed = 0
    fingerprints_generated = 0
    fingerprints_written = 0
    failures: list[dict[str, str]] = []

    while True:
        batch = repo.list_incidents_batch(offset=offset, limit=step)
        if not batch:
            break
        pending_rows: list[dict[str, Any]] = []
        for row in batch:
            inc_id = str(row.get("id") or "unknown")
            try:
                inc, ident = _candidate_row_to_normalized(
                    row, authorized_scope_id=authorized_scope_id
                )
                bundle = generate_fingerprints(
                    ident,
                    title=inc.title,
                    fingerprint_version=fingerprint_version,
                )
                fp_rows = fingerprint_bundle_to_rows(ident, bundle)
                fingerprints_generated += len(fp_rows)
                pending_rows.extend(fp_rows)
                processed += 1
            except Exception as exc:
                failures.append({"incident_id": inc_id, "error": type(exc).__name__})

        if not dry_run and pending_rows:
            fingerprints_written += repo.upsert_fingerprints(pending_rows)

        if len(batch) < step:
            break
        offset += step

    return {
        "dry_run": dry_run,
        "batch_size": step,
        "fingerprint_version": fingerprint_version,
        "authorized_scope_id": authorized_scope_id,
        "incidents_processed": processed,
        "fingerprints_generated": fingerprints_generated,
        "fingerprints_written": fingerprints_written,
        "failures": failures,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Backfill historical incident fingerprints safely.")
    parser.add_argument("--dry-run", action="store_true", help="Compute fingerprints without writing.")
    parser.add_argument("--batch-size", type=int, default=100, help="Batch size (1..1000).")
    parser.add_argument("--scope", type=str, default="default", help="Authorized scope ID.")
    parser.add_argument("--version", type=str, default=FINGERPRINT_VERSION, help="Fingerprint version.")
    args = parser.parse_args()
    summary = backfill_fingerprints(
        authorized_scope_id=args.scope,
        fingerprint_version=args.version,
        batch_size=args.batch_size,
        dry_run=args.dry_run,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
