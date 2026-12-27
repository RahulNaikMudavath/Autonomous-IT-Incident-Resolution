"""Reproducible evaluation utility for Step 1.4 Severity & Priority Assessment.

Run with:
    python -m agents.triage.assessment.evaluator
"""

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import time
from typing import Any

from agents.triage.assessment.engine import AssessmentEngine
from agents.triage.assessment.enums import (
    AssessmentBasis,
    AssessmentSeverity,
    EnvironmentLevel,
    PRIORITY_RANK,
    PriorityLevel,
    SEVERITY_RANK,
    ServiceCriticalityTier,
)
from agents.triage.assessment.policy import AssessmentPolicy
from agents.triage.assessment.schemas import ServiceMetadataInput
from agents.triage.normalizer import finalize_normalized_incident

_FIXED_CLOCK = datetime(2026, 12, 27, 4, 0, 0, tzinfo=timezone.utc)
_REPO_ROOT = Path(__file__).resolve().parents[3]


def _build_service_metadata(raw: dict[str, Any] | None) -> ServiceMetadataInput | None:
    if not raw:
        return None
    return ServiceMetadataInput(
        service_name=str(raw["service_name"]),
        environment=EnvironmentLevel(raw["environment"]) if raw.get("environment") else None,
        criticality=ServiceCriticalityTier(raw.get("criticality", "UNKNOWN")),
        customer_facing=raw.get("customer_facing"),
        contractual_response_sla_minutes=raw.get("contractual_response_sla_minutes"),
        contractual_resolution_sla_minutes=raw.get("contractual_resolution_sla_minutes"),
    )


def _macro_f1(pairs: list[tuple[str, str]]) -> tuple[dict[str, dict[str, float]], float]:
    labels = sorted({g for g, _ in pairs} | {p for _, p in pairs})
    per_class: dict[str, dict[str, float]] = {}
    f1s: list[float] = []
    for label in labels:
        tp = sum(1 for g, p in pairs if g == label and p == label)
        fp = sum(1 for g, p in pairs if g != label and p == label)
        fn = sum(1 for g, p in pairs if g == label and p != label)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        support = sum(1 for g, _ in pairs if g == label)
        per_class[label] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": support,
        }
        if support > 0:
            f1s.append(f1)
    macro = round(sum(f1s) / len(f1s), 4) if f1s else 0.0
    return per_class, macro


def evaluate_dataset(dataset_path: Path, *, policy: AssessmentPolicy | None = None) -> dict[str, Any]:
    rows = json.loads(dataset_path.read_text(encoding="utf-8"))
    engine = AssessmentEngine(policy=policy)

    sev_pairs: list[tuple[str, str]] = []
    pri_pairs: list[tuple[str, str]] = []
    sev_cm: dict[str, dict[str, int]] = {}
    pri_cm: dict[str, dict[str, int]] = {}
    latencies_ms: list[float] = []

    review_count = 0
    sev_unknown_count = 0
    crit_total = 0
    crit_recalled = 0
    crit_under_triage = 0
    non_crit_total = 0
    false_crit_esc = 0
    pri_under = 0
    pri_over = 0
    pri_comparable = 0
    mismatches: list[dict[str, Any]] = []

    for row in rows:
        raw_inc = row["incident"]
        inc = finalize_normalized_incident(
            incident_id=row["id"],
            source=raw_inc.get("source", "manual"),
            title=raw_inc["title"],
            description=raw_inc.get("description", ""),
            service=raw_inc.get("service"),
            host=raw_inc.get("host"),
            environment=raw_inc.get("environment"),
            reported_severity=raw_inc.get("reported_severity"),
            status=raw_inc.get("status"),
            occurred_at=raw_inc.get("occurred_at"),
            labels=raw_inc.get("labels", {}),
            annotations=raw_inc.get("annotations", {}),
            metrics=raw_inc.get("metrics", []),
            logs=raw_inc.get("logs", []),
            metadata=raw_inc.get("metadata", {}),
        )
        svc_meta = _build_service_metadata(row.get("service_metadata"))
        basis = AssessmentBasis(row.get("assessment_basis", "CURRENT_STATE"))
        clock = _FIXED_CLOCK
        if row.get("assessed_at"):
            clock = datetime.fromisoformat(row["assessed_at"].replace("Z", "+00:00"))

        t0 = time.perf_counter()
        res = engine.assess(
            inc,
            service_metadata=svc_meta,
            assessment_basis=basis,
            assessed_at=clock,
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        exp_sev = row["expected_severity"]
        pred_sev = res.assessed_severity.value
        exp_pri = row["expected_priority"]
        pred_pri = res.priority.value

        sev_pairs.append((exp_sev, pred_sev))
        pri_pairs.append((exp_pri, pred_pri))
        sev_cm.setdefault(exp_sev, {})[pred_sev] = sev_cm.get(exp_sev, {}).get(pred_sev, 0) + 1
        pri_cm.setdefault(exp_pri, {})[pred_pri] = pri_cm.get(exp_pri, {}).get(pred_pri, 0) + 1

        if res.requires_human_review:
            review_count += 1
        if res.assessed_severity == AssessmentSeverity.UNKNOWN:
            sev_unknown_count += 1

        if exp_sev == "CRITICAL":
            crit_total += 1
            if pred_sev == "CRITICAL":
                crit_recalled += 1
            else:
                crit_under_triage += 1
        else:
            non_crit_total += 1
            if pred_sev == "CRITICAL" and any(
                r.rule_type == "severity_escalation" for r in res.applied_rules
            ):
                false_crit_esc += 1

        if exp_pri != "UNKNOWN" and pred_pri != "UNKNOWN":
            pri_comparable += 1
            er = PRIORITY_RANK[PriorityLevel(exp_pri)]
            pr = PRIORITY_RANK[PriorityLevel(pred_pri)]
            if pr < er:
                pri_under += 1
            elif pr > er:
                pri_over += 1

        if pred_sev != exp_sev or pred_pri != exp_pri:
            mismatches.append(
                {
                    "id": row["id"],
                    "expected_severity": exp_sev,
                    "predicted_severity": pred_sev,
                    "severity_score": res.severity_score,
                    "expected_priority": exp_pri,
                    "predicted_priority": pred_pri,
                    "impact": res.impact.level.value,
                    "urgency": res.urgency.level.value,
                    "coverage": res.evidence_coverage,
                }
            )

    n = len(rows)
    sev_correct = sum(1 for g, p in sev_pairs if g == p)
    pri_correct = sum(1 for g, p in pri_pairs if g == p)
    sev_per_class, sev_macro_f1 = _macro_f1(sev_pairs)
    pri_per_class, pri_macro_f1 = _macro_f1(pri_pairs)
    sorted_lat = sorted(latencies_ms)
    p95_idx = min(len(sorted_lat) - 1, int(round(0.95 * (len(sorted_lat) - 1))))

    return {
        "dataset": dataset_path.name,
        "total_cases": n,
        "severity_accuracy": round(sev_correct / n, 4) if n else 0.0,
        "priority_accuracy": round(pri_correct / n, 4) if n else 0.0,
        "severity_macro_f1": sev_macro_f1,
        "priority_macro_f1": pri_macro_f1,
        "severity_per_class": sev_per_class,
        "priority_per_class": pri_per_class,
        "severity_confusion_matrix": sev_cm,
        "priority_confusion_matrix": pri_cm,
        "assessment_coverage": round((n - sev_unknown_count) / n, 4) if n else 0.0,
        "unknown_rate": round(sev_unknown_count / n, 4) if n else 0.0,
        "critical_recall": round(crit_recalled / crit_total, 4) if crit_total else None,
        "critical_under_triage_rate": round(crit_under_triage / crit_total, 4) if crit_total else None,
        "false_critical_escalation_rate": round(false_crit_esc / non_crit_total, 4) if non_crit_total else None,
        "priority_underestimation_rate": round(pri_under / pri_comparable, 4) if pri_comparable else None,
        "priority_overestimation_rate": round(pri_over / pri_comparable, 4) if pri_comparable else None,
        "human_review_rate": round(review_count / n, 4) if n else 0.0,
        "latency_median_ms": round(statistics.median(sorted_lat), 3) if sorted_lat else 0.0,
        "latency_p95_ms": round(sorted_lat[p95_idx], 3) if sorted_lat else 0.0,
        "mismatches": mismatches,
        "severity_distribution": dict(Counter(p for _, p in sev_pairs)),
    }


def main() -> None:
    fixtures_dir = _REPO_ROOT / "tests" / "fixtures"
    report = {
        "dev": evaluate_dataset(fixtures_dir / "assessment_dev_dataset.json"),
        "held_out_eval": evaluate_dataset(fixtures_dir / "assessment_eval_dataset.json"),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
