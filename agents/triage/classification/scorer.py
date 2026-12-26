"""Specificity-aware, transparent, bounded evidence-based scoring (Step 1.3.2)."""

from dataclasses import dataclass
import re

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agents.triage.classification.feature_extractor import (
    ExtractedFeatures,
    ParsedMetric,
)
from agents.triage.classification.rules import (
    ClassificationRule,
    EvidenceSpecificity,
    FieldBucket,
    MatchCondition,
)
from agents.triage.classification.schemas import (
    CandidateClassification,
    ClassificationEvidence,
    ConfidenceLevel,
)
from agents.triage.classification.taxonomy import IncidentCategory, IncidentSubcategory


class EvidenceWeights(BaseModel):
    """Configurable engineering default weights (not calibrated probabilities)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    generic_keyword: float = Field(default=10.0, ge=0.0, le=100.0)
    contextual_service_or_host: float = Field(default=5.0, ge=0.0, le=100.0)
    exact_alert_name: float = Field(default=40.0, ge=0.0, le=100.0)
    structured_metric_or_code: float = Field(default=30.0, ge=0.0, le=100.0)
    high_diagnostic_signature: float = Field(default=60.0, ge=0.0, le=100.0)
    definitive_diagnostic_signature: float = Field(default=65.0, ge=0.0, le=100.0)
    title_phrase: float = Field(default=25.0, ge=0.0, le=100.0)
    description_phrase: float = Field(default=20.0, ge=0.0, le=100.0)
    log_evidence: float = Field(default=15.0, ge=0.0, le=100.0)
    label_or_annotation: float = Field(default=10.0, ge=0.0, le=100.0)


class ClassificationPolicy(BaseModel):
    """Configurable decision thresholds validated on construction."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = True
    min_confidence: float = Field(default=0.60, gt=0.0, le=1.0)
    high_confidence: float = Field(default=0.80, gt=0.0, le=1.0)
    min_margin: float = Field(default=0.10, ge=0.0, le=1.0)
    weights: EvidenceWeights = Field(default_factory=EvidenceWeights)

    @model_validator(mode="after")
    def _validate_thresholds(self) -> "ClassificationPolicy":
        if self.high_confidence < self.min_confidence:
            raise ValueError("high_confidence must be >= min_confidence.")
        return self


@dataclass(frozen=True)
class ConditionMatch:
    bucket: FieldBucket
    source_field: str
    matched_value: str
    contribution_score: float
    signal_key: str
    specificity: EvidenceSpecificity


def _bucket_weight(
    bucket: FieldBucket,
    condition: MatchCondition,
    weights: EvidenceWeights,
    *,
    standalone_capable: bool = False,
) -> float:
    if condition.weight_override is not None:
        return condition.weight_override

    spec = condition.specificity
    if spec == EvidenceSpecificity.GENERIC:
        return weights.generic_keyword
    if spec == EvidenceSpecificity.CONTEXTUAL:
        return weights.contextual_service_or_host
    if spec == EvidenceSpecificity.DEFINITIVE and standalone_capable:
        return weights.definitive_diagnostic_signature
    if spec == EvidenceSpecificity.HIGH and standalone_capable:
        return weights.high_diagnostic_signature

    if condition.kind == "exact_alert_name":
        return weights.exact_alert_name
    if condition.kind in ("metric_threshold", "http_status"):
        return weights.structured_metric_or_code
    mapping: dict[FieldBucket, float] = {
        "alert_name": weights.exact_alert_name,
        "metrics": weights.structured_metric_or_code,
        "title": weights.title_phrase,
        "description": weights.description_phrase,
        "logs": weights.log_evidence,
        "labels_annotations": weights.label_or_annotation,
        "context": weights.contextual_service_or_host,
    }
    return mapping[bucket]


def _word_boundary_match(needle: str, haystack: str) -> str | None:
    if not needle or not haystack:
        return None
    escaped = re.escape(needle.strip())
    escaped = re.sub(r"\\ ", r"\\s+", escaped)
    pattern = rf"(?<!\w){escaped}(?!\w)"
    m = re.search(pattern, haystack, re.IGNORECASE | re.UNICODE)
    return m.group(0) if m else None


def _compare_numeric(actual: float, op: str, threshold: float) -> bool:
    if op == "gt":
        return actual > threshold
    if op == "gte":
        return actual >= threshold
    if op == "lt":
        return actual < threshold
    if op == "lte":
        return actual <= threshold
    if op == "eq":
        return actual == threshold
    return False


def _compare_metric(metric: ParsedMetric, op: str, threshold: float) -> bool:
    return _compare_numeric(metric.value, op, threshold)


def _match_single_text(condition: MatchCondition, text: str) -> str | None:
    if condition.kind == "regex":
        m = re.search(condition.value, text, re.IGNORECASE | re.UNICODE)
        return m.group(0) if m else None
    if condition.kind in ("phrase", "keyword"):
        return _word_boundary_match(condition.value, text)
    return None


def _match_text_in_buckets(
    condition: MatchCondition,
    features: ExtractedFeatures,
    rule_buckets: tuple[FieldBucket, ...],
    weights: EvidenceWeights,
    *,
    standalone_capable: bool = False,
) -> list[ConditionMatch]:
    target_buckets = condition.fields or rule_buckets
    matches: list[ConditionMatch] = []
    needle = condition.value.strip()

    for bucket in target_buckets:
        if bucket == "alert_name":
            if not features.alert_name:
                continue
            if condition.kind == "exact_alert_name":
                if features.alert_name.lower() == needle.lower():
                    matches.append(
                        ConditionMatch(
                            bucket="alert_name",
                            source_field="alert_name",
                            matched_value=features.alert_name[:120],
                            contribution_score=_bucket_weight(
                                "alert_name", condition, weights, standalone_capable=standalone_capable
                            ),
                            signal_key=condition.signal_group or f"alert:{needle.lower()}",
                            specificity=condition.specificity,
                        )
                    )
            else:
                matched = _match_single_text(condition, features.alert_name)
                if matched:
                    matches.append(
                        ConditionMatch(
                            bucket="alert_name",
                            source_field="alert_name",
                            matched_value=matched[:120],
                            contribution_score=_bucket_weight(
                                "alert_name", condition, weights, standalone_capable=standalone_capable
                            ),
                            signal_key=condition.signal_group or f"alert:{needle.lower()}",
                            specificity=condition.specificity,
                        )
                    )
        elif bucket == "title":
            if not features.title:
                continue
            matched = _match_single_text(condition, features.title)
            if matched:
                matches.append(
                    ConditionMatch(
                        bucket="title",
                        source_field="title",
                        matched_value=matched[:120],
                        contribution_score=_bucket_weight(
                            "title", condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"title:{needle.lower()}",
                        specificity=condition.specificity,
                    )
                )
        elif bucket == "description":
            if not features.description_active:
                continue
            matched = _match_single_text(condition, features.description_active)
            if matched:
                matches.append(
                    ConditionMatch(
                        bucket="description",
                        source_field="description",
                        matched_value=matched[:120],
                        contribution_score=_bucket_weight(
                            "description", condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"desc:{needle.lower()}",
                        specificity=condition.specificity,
                    )
                )
        elif bucket == "logs":
            # Stop at first matching log line per condition to prevent log spam inflation.
            for idx, line in enumerate(features.logs_active):
                matched = _match_single_text(condition, line)
                if matched:
                    is_error_code = (condition.signal_group or "").startswith("error_code:")
                    out_bucket: FieldBucket = "metrics" if is_error_code else "logs"
                    out_field = f"error_code[{idx}]" if is_error_code else f"logs[{idx}]"
                    matches.append(
                        ConditionMatch(
                            bucket=out_bucket,
                            source_field=out_field,
                            matched_value=matched[:120],
                            contribution_score=_bucket_weight(
                                "logs", condition, weights, standalone_capable=standalone_capable
                            ),
                            signal_key=condition.signal_group or f"logs:{needle.lower()}",
                            specificity=condition.specificity,
                        )
                    )
                    break
        elif bucket == "metrics":
            if not features.metrics_text:
                continue
            matched = _match_single_text(condition, features.metrics_text)
            if matched:
                matches.append(
                    ConditionMatch(
                        bucket="metrics",
                        source_field="metrics",
                        matched_value=matched[:120],
                        contribution_score=_bucket_weight(
                            "metrics", condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"metrics:{needle.lower()}",
                        specificity=condition.specificity,
                    )
                )
        elif bucket == "labels_annotations":
            if not features.labels_annotations_text:
                continue
            matched = _match_single_text(condition, features.labels_annotations_text)
            if matched:
                matches.append(
                    ConditionMatch(
                        bucket="labels_annotations",
                        source_field="labels_annotations",
                        matched_value=matched[:120],
                        contribution_score=_bucket_weight(
                            "labels_annotations", condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"la:{needle.lower()}",
                        specificity=condition.specificity,
                    )
                )
        elif bucket == "context":
            if not features.context_text:
                continue
            matched = _match_single_text(condition, features.context_text)
            if matched:
                matches.append(
                    ConditionMatch(
                        bucket="context",
                        source_field="service_host",
                        matched_value=matched[:120],
                        contribution_score=_bucket_weight(
                            "context", condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"ctx:{needle.lower()}",
                        specificity=condition.specificity,
                    )
                )
    return matches


def evaluate_condition(
    condition: MatchCondition,
    features: ExtractedFeatures,
    rule_buckets: tuple[FieldBucket, ...],
    weights: EvidenceWeights,
    *,
    standalone_capable: bool = False,
) -> list[ConditionMatch]:
    """Evaluate a single declarative condition against extracted features."""
    if condition.kind == "quantitative_text":
        assert condition.operator is not None and condition.threshold is not None
        target_kind = condition.value.strip().lower()
        target_buckets = condition.fields or rule_buckets
        for qty in features.text_quantities:
            if qty.kind != target_kind:
                continue
            if qty.bucket not in target_buckets:
                continue
            if condition.metric_unit and qty.unit != condition.metric_unit:
                continue
            if _compare_numeric(qty.value, condition.operator, condition.threshold):
                bkt: FieldBucket = qty.bucket  # type: ignore[assignment]
                return [
                    ConditionMatch(
                        bucket=bkt,
                        source_field=qty.source_field,
                        matched_value=qty.raw_match[:120],
                        contribution_score=_bucket_weight(
                            bkt, condition, weights, standalone_capable=standalone_capable
                        ),
                        signal_key=condition.signal_group or f"qty:{qty.kind}:{qty.bucket}",
                        specificity=condition.specificity,
                    )
                ]
        return []

    if condition.kind == "metric_threshold":
        assert condition.operator is not None and condition.threshold is not None
        needle = condition.value.lower()
        for metric in features.metrics:
            if needle in metric.name.lower():
                if condition.metric_unit and metric.unit != condition.metric_unit:
                    continue
                if _compare_metric(metric, condition.operator, condition.threshold):
                    return [
                        ConditionMatch(
                            bucket="metrics",
                            source_field=f"metrics.{metric.name}",
                            matched_value=f"{metric.name}={metric.raw_value}"[:120],
                            contribution_score=(
                                condition.weight_override
                                if condition.weight_override is not None
                                else weights.structured_metric_or_code
                            ),
                            signal_key=condition.signal_group or f"metric:{needle}",
                            specificity=condition.specificity,
                        )
                    ]
        return []

    if condition.kind == "http_status":
        target = condition.value.strip().lower()
        matched_code: str | None = None
        if target in ("5xx", "4xx"):
            prefix = target[0]
            candidates = sorted(
                c for c in features.http_status_codes if c.startswith(prefix) and c != target
            )
            if candidates:
                matched_code = candidates[0]
            elif target in features.http_status_codes:
                matched_code = target
        elif target in features.http_status_codes:
            matched_code = target

        if matched_code:
            return [
                ConditionMatch(
                    bucket="metrics",
                    source_field="http_status",
                    matched_value=f"HTTP {matched_code}",
                    contribution_score=(
                        condition.weight_override
                        if condition.weight_override is not None
                        else weights.structured_metric_or_code
                    ),
                    signal_key=condition.signal_group or f"http:{target}",
                    specificity=condition.specificity,
                )
            ]
        return []

    if condition.kind in ("field_equals", "field_contains"):
        key = (condition.field or "").lower()
        actual = features.labels_annotations_map.get(key) or features.context_map.get(key)
        if not actual:
            return []
        ok = (
            actual.lower() == condition.value.strip().lower()
            if condition.kind == "field_equals"
            else condition.value.strip().lower() in actual.lower()
        )
        if ok:
            src = "labels_annotations" if key in features.labels_annotations_map else "service_host"
            bkt: FieldBucket = "labels_annotations" if src == "labels_annotations" else "context"
            return [
                ConditionMatch(
                    bucket=bkt,
                    source_field=f"{src}.{key}",
                    matched_value=f"{key}={actual}"[:120],
                    contribution_score=_bucket_weight(
                        bkt, condition, weights, standalone_capable=standalone_capable
                    ),
                    signal_key=condition.signal_group or f"field:{key}:{condition.value.lower()}",
                    specificity=condition.specificity,
                )
            ]
        return []

    return _match_text_in_buckets(
        condition, features, rule_buckets, weights, standalone_capable=standalone_capable
    )


def evaluate_rule(
    rule: ClassificationRule,
    features: ExtractedFeatures,
    weights: EvidenceWeights,
) -> list[ConditionMatch]:
    """Evaluate AND/OR conditions and exclusion guards for a single rule."""
    if not rule.enabled:
        return []

    for excl in rule.exclusion_conditions:
        if evaluate_condition(excl, features, rule.applicable_fields, weights):
            return []

    collected: list[ConditionMatch] = []

    if rule.all_conditions:
        for cond in rule.all_conditions:
            hits = evaluate_condition(
                cond,
                features,
                rule.applicable_fields,
                weights,
                standalone_capable=rule.standalone_capable,
            )
            if not hits:
                return []
            collected.extend(hits)

    if rule.any_conditions:
        any_hits: list[ConditionMatch] = []
        for cond in rule.any_conditions:
            any_hits.extend(
                evaluate_condition(
                    cond,
                    features,
                    rule.applicable_fields,
                    weights,
                    standalone_capable=rule.standalone_capable,
                )
            )
        if not any_hits:
            return []
        collected.extend(any_hits)

    return collected


def score_candidates(
    rules: list[ClassificationRule],
    features: ExtractedFeatures,
    weights: EvidenceWeights,
) -> tuple[
    list[CandidateClassification],
    dict[tuple[IncidentCategory, IncidentSubcategory], list[ClassificationEvidence]],
]:
    """Score candidate category/subcategory pairs deterministically without inflation.

    Deduplication rule:
    - Within each candidate and field bucket, keep ONLY the single strongest
      match so repeated phrases, overlapping regexes, or text-as-metric echoes
      from the same field never artificially inflate confidence.
    """
    bucket_best: dict[
        tuple[IncidentCategory, IncidentSubcategory],
        dict[FieldBucket, ConditionMatch],
    ] = {}
    rule_ids_by_pair: dict[tuple[IncidentCategory, IncidentSubcategory], set[str]] = {}
    evidence_by_pair: dict[
        tuple[IncidentCategory, IncidentSubcategory],
        list[ClassificationEvidence],
    ] = {}

    for rule in rules:
        hits = evaluate_rule(rule, features, weights)
        if not hits:
            continue
        pair = (rule.category, rule.subcategory)
        pair_buckets = bucket_best.setdefault(pair, {})
        pair_rules = rule_ids_by_pair.setdefault(pair, set())
        pair_rules.add(rule.rule_id)
        pair_evidence = evidence_by_pair.setdefault(pair, [])

        for hit in hits:
            prev = pair_buckets.get(hit.bucket)
            if prev is None or hit.contribution_score > prev.contribution_score:
                pair_buckets[hit.bucket] = hit
                pair_evidence.append(
                    ClassificationEvidence(
                        rule_id=rule.rule_id,
                        source_field=hit.source_field,
                        matched_value=hit.matched_value,
                        contribution_score=hit.contribution_score,
                        specificity=hit.specificity.value,
                    )
                )

    candidates: list[CandidateClassification] = []
    deduped_evidence: dict[
        tuple[IncidentCategory, IncidentSubcategory], list[ClassificationEvidence]
    ] = {}

    for pair, best_map in bucket_best.items():
        raw_score = sum(m.contribution_score for m in best_map.values())
        score = round(min(1.0, raw_score / 100.0), 4)
        winning_values = {
            (m.source_field, m.matched_value, m.contribution_score)
            for m in best_map.values()
        }
        filtered_ev: list[ClassificationEvidence] = []
        seen_keys: set[tuple[str, str, float]] = set()
        for ev in evidence_by_pair[pair]:
            key = (ev.source_field, ev.matched_value, ev.contribution_score)
            if key in winning_values and key not in seen_keys:
                seen_keys.add(key)
                filtered_ev.append(ev)
        filtered_ev.sort(key=lambda e: (-e.contribution_score, e.source_field, e.rule_id))
        deduped_evidence[pair] = filtered_ev

        candidates.append(
            CandidateClassification(
                category=pair[0],
                subcategory=pair[1],
                score=score,
                raw_score=raw_score,
                supporting_rule_ids=sorted(rule_ids_by_pair[pair]),
            )
        )

    candidates.sort(
        key=lambda c: (-c.score, -c.raw_score, c.category.value, c.subcategory.value)
    )
    return candidates, deduped_evidence


def confidence_level_for_score(score: float, policy: ClassificationPolicy) -> ConfidenceLevel:
    if score <= 0.0:
        return "NONE"
    if score >= policy.high_confidence:
        return "HIGH"
    if score >= policy.min_confidence:
        return "MEDIUM"
    return "LOW"
