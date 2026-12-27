"""Reproducible evaluation & scaling benchmark CLI for Step 1.5 Incident Deduplication.

Usage:
    python -m agents.triage.deduplication.evaluator
    python -m agents.triage.deduplication.evaluator --benchmark
"""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import statistics
import time
from typing import Any

from agents.triage.classification import IncidentClassifier
from agents.triage.deduplication.engine import DeduplicationEngine
from agents.triage.deduplication.enums import DeduplicationDecision
from agents.triage.deduplication.fingerprint import generate_fingerprints
from agents.triage.deduplication.identity_resolver import resolve_identity
from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.normalizer import finalize_normalized_incident
from agents.triage.schemas import NormalizedIncident

_REPO_ROOT = Path(__file__).resolve().parents[3]
_FIXED_NOW = datetime(2026, 12, 27, 4, 0, 0, tzinfo=timezone.utc)


def _to_inc(raw: dict[str, Any]) -> NormalizedIncident:
    return finalize_normalized_incident(
        incident_id=raw["incident_id"],
        source=raw.get("source", "manual"),
        source_event_id=raw.get("source_event_id"),
        title=raw["title"],
        description=raw.get("description", ""),
        service=raw.get("service"),
        host=raw.get("host"),
        environment=raw.get("environment"),
        alert_name=raw.get("alert_name"),
        reported_severity=raw.get("reported_severity"),
        status=raw.get("status", "Investigating"),
        occurred_at=raw.get("occurred_at"),
        labels=raw.get("labels", {}),
        metadata=raw.get("metadata", {}),
    )


def evaluate_dataset(dataset_path: Path, *, policy: DeduplicationPolicy | None = None) -> dict[str, Any]:
    rows = json.loads(dataset_path.read_text(encoding="utf-8"))
    pol = policy if policy is not None else DeduplicationPolicy(persist_fingerprints=False)
    clf = IncidentClassifier()
    engine = DeduplicationEngine(policy=pol)

    tp = fp = tn = fn = 0
    abstained = 0
    review_count = 0
    ambiguous_count = 0
    insuff_count = 0
    potential_reduction = 0
    decisions: Counter[str] = Counter()
    latencies_ms: list[float] = []
    mismatches: list[dict[str, Any]] = []

    for row in rows:
        inc = _to_inc(row["incoming"])
        cand_list = [(_to_inc(c), None) for c in row.get("candidates", [])]
        inc_clf = clf.classify(inc)

        t0 = time.perf_counter()
        res = engine.deduplicate(
            inc,
            classification=inc_clf,
            policy_override=pol,
            candidates_override=cand_list,
            assessed_at=_FIXED_NOW,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        decisions[res.decision.value] += 1

        if res.requires_human_review:
            review_count += 1
        if res.decision == DeduplicationDecision.AMBIGUOUS:
            ambiguous_count += 1
        if res.decision == DeduplicationDecision.INSUFFICIENT_EVIDENCE:
            insuff_count += 1

        is_pos_expected = bool(row["expected_is_duplicate"])
        is_pos_pred = res.is_duplicate_recommended
        is_abstain = res.decision in (
            DeduplicationDecision.AMBIGUOUS,
            DeduplicationDecision.INSUFFICIENT_EVIDENCE,
            DeduplicationDecision.POSSIBLE_DUPLICATE,
        )

        if is_abstain:
            abstained += 1
        elif is_pos_expected and is_pos_pred:
            tp += 1
            potential_reduction += 1
        elif (not is_pos_expected) and is_pos_pred:
            fp += 1
        elif (not is_pos_expected) and (not is_pos_pred):
            tn += 1
        else:
            fn += 1

        if res.decision.value != row["expected_decision"]:
            mismatches.append(
                {
                    "id": row["id"],
                    "expected_decision": row["expected_decision"],
                    "predicted_decision": res.decision.value,
                    "similarity": res.similarity_score,
                    "confidence": res.confidence,
                    "coverage": res.evidence_coverage,
                }
            )

    n = len(rows)
    decided = tp + fp + tn + fn
    prec = round(tp / (tp + fp), 4) if (tp + fp) else None
    rec = round(tp / (tp + fn), 4) if (tp + fn) else None
    f1 = (
        round((2 * prec * rec) / (prec + rec), 4)
        if (prec is not None and rec is not None and (prec + rec) > 0)
        else None
    )
    fdr = round(fp / (tp + fp), 4) if (tp + fp) else None
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else None
    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1))))

    return {
        "dataset": dataset_path.name,
        "total_cases": n,
        "decided_cases": decided,
        "abstained_cases": abstained,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "accuracy_on_decided": round((tp + tn) / decided, 4) if decided else None,
        "false_duplicate_rate": fdr,
        "false_positive_rate": fpr,
        "decision_coverage": round(decided / n, 4) if n else 0.0,
        "human_review_rate": round(review_count / n, 4) if n else 0.0,
        "ambiguous_rate": round(ambiguous_count / n, 4) if n else 0.0,
        "insufficient_evidence_rate": round(insuff_count / n, 4) if n else 0.0,
        "potential_alert_noise_reduction_count": potential_reduction,
        "actual_suppression_count": 0,
        "actual_merge_count": 0,
        "decision_distribution": dict(decisions),
        "latency_median_ms": round(statistics.median(sorted_lat), 3) if sorted_lat else 0.0,
        "latency_p95_ms": round(sorted_lat[p95_idx], 3) if sorted_lat else 0.0,
        "mismatches": mismatches,
    }


def run_benchmark(sizes: tuple[int, ...] = (100, 1000, 10000)) -> list[dict[str, Any]]:
    """Measure fingerprint generation & bounded evaluation scaling (in-memory synthetic)."""
    results: list[dict[str, Any]] = []
    pol = DeduplicationPolicy(persist_fingerprints=False, max_candidates=100)
    engine = DeduplicationEngine(policy=pol)
    base_time = datetime(2026, 12, 27, 3, 0, 0, tzinfo=timezone.utc)

    for size in sizes:
        synth: list[tuple[NormalizedIncident, Any]] = []
        t_gen_start = time.perf_counter()
        for idx in range(size):
            inc = _to_inc(
                {
                    "incident_id": f"SYN-{idx:05d}",
                    "source": "alertmanager",
                    "title": f"High CPU usage on web-{idx % 50:02d}",
                    "description": f"CPU utilization high on host web-{idx % 50:02d}",
                    "service": f"web-tier-{idx % 10}",
                    "host": f"web-{idx % 50:02d}",
                    "environment": "production",
                    "alert_name": "HighCPU",
                    "occurred_at": (base_time + timedelta(seconds=idx)).isoformat().replace("+00:00", "Z"),
                }
            )
            ident = resolve_identity(inc)
            generate_fingerprints(ident, title=inc.title)
            synth.append((inc, ident))
        gen_ms = (time.perf_counter() - t_gen_start) * 1000.0

        probe = synth[-1][0]
        t_eval_start = time.perf_counter()
        res = engine.deduplicate(probe, candidates_override=synth[:-1], assessed_at=_FIXED_NOW)
        eval_ms = (time.perf_counter() - t_eval_start) * 1000.0

        results.append(
            {
                "dataset_size": size,
                "fingerprint_batch_ms": round(gen_ms, 2),
                "avg_fingerprint_ms": round(gen_ms / size, 4),
                "bounded_dedup_eval_ms": round(eval_ms, 2),
                "candidates_evaluated": res.candidate_summary.evaluated,
                "truncated": res.candidate_summary.truncated,
            }
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate and benchmark Step 1.5 deduplication.")
    parser.add_argument("--benchmark", action="store_true", help="Include 100/1k/10k scaling benchmark.")
    args = parser.parse_args()

    fixtures = _REPO_ROOT / "tests" / "fixtures"
    report: dict[str, Any] = {
        "dev": evaluate_dataset(fixtures / "deduplication_dev_dataset.json"),
        "held_out_eval": evaluate_dataset(fixtures / "deduplication_eval_dataset.json"),
    }
    if args.benchmark:
        report["benchmarks"] = run_benchmark()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
