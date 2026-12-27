"""Deterministic Jaccard + Cosine token similarity (no external ML/LLM deps)."""

from collections import Counter
import math

from agents.triage.deduplication.policy import DeduplicationPolicy
from agents.triage.deduplication.text_normalizer import normalize_symptom_text


def jaccard_similarity(tokens_a: list[str], tokens_b: list[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    set_a = set(tokens_a)
    set_b = set(tokens_b)
    union = set_a | set_b
    if not union:
        return 0.0
    return round(len(set_a & set_b) / len(union), 6)


def cosine_similarity(tokens_a: list[str], tokens_b: list[str]) -> float:
    if not tokens_a or not tokens_b:
        return 0.0
    ca = Counter(tokens_a)
    cb = Counter(tokens_b)
    dot = sum(ca[t] * cb[t] for t in ca.keys() & cb.keys())
    norm_a = math.sqrt(sum(v * v for v in ca.values()))
    norm_b = math.sqrt(sum(v * v for v in cb.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return round(min(1.0, max(0.0, dot / (norm_a * norm_b))), 6)


def combined_text_similarity(
    text_a: str | None,
    text_b: str | None,
    policy: DeduplicationPolicy,
) -> tuple[float | None, bool]:
    """Return (combined_similarity_or_None_if_missing, only_generic_remediation)."""
    _na, tok_a, rem_a = normalize_symptom_text(text_a)
    _nb, tok_b, rem_b = normalize_symptom_text(text_b)
    if rem_a or rem_b:
        if not tok_a or not tok_b:
            return None, True
    if not tok_a or not tok_b:
        return None, False
    jac = jaccard_similarity(tok_a, tok_b)
    cos = cosine_similarity(tok_a, tok_b)
    score = policy.jaccard_weight * jac + policy.cosine_weight * cos
    return round(min(1.0, max(0.0, score)), 4), False
