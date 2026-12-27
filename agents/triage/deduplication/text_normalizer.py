"""Deterministic, technical-token-preserving text normalizer for Step 1.5."""

import re
import unicodedata

from agents.core.contracts import sanitize_payload

MAX_NORM_CHARS = 2000

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
        "on", "in", "at", "to", "for", "of", "with", "by", "from", "into",
        "that", "this", "it", "as", "and", "or",
    }
)

# Synonym canonicalization strictly preserving distinct technical concepts.
_SYNONYMS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bcpu\s+(?:utilization|usage)\b"), "cpu usage"),
    (re.compile(r"\bmemory\s+(?:utilization|usage)\b"), "memory usage"),
    (re.compile(r"\bdisk\s+(?:utilization|usage)\b"), "disk usage"),
    (re.compile(r"\b(?:high|elevated)\s+(cpu|memory|disk|latency)\b"), r"high \1"),
    (re.compile(r"\b(cpu|memory|disk|latency)\s+(?:high|elevated)\b"), r"high \1"),
)

# Generic post-incident / remediation phrases stripped before symptom similarity.
_GENERIC_REMEDIATION_RE = re.compile(
    r"(?i)\b(?:service\s+restored(?:\s+successfully)?|investigation\s+completed|"
    r"flushed\s+coredns\s+cache(?:\s+pods)?|terminated\s+idle\s+(?:database\s+)?connections|"
    r"captured\s+heap\s+dump|incident\s+resolved(?:\s+successfully)?|"
    r"issue\s+mitigated|rollback\s+completed)\b"
)

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.:/-]*", re.UNICODE)
_WS_RE = re.compile(r"\s+")
_PUNCT_RE = re.compile(r"[^\w\s.:/-]", re.UNICODE)
_HTTP_CODE_RE = re.compile(r"(?i)\b(?:http|status)\s*[:=]?\s*([45]\d{2})\b|\b([45]0[0-9]|5[01][0-9])\s+(?:bad\s+gateway|service\s+unavailable|gateway\s+timeout|internal\s+server\s+error|unauthorized|forbidden|too\s+many\s+requests)\b")
_ERROR_CODE_RE = re.compile(r"(?i)\b(ERR_[A-Z0-9_]+|ECONNREFUSED|ETIMEDOUT|NXDOMAIN|OOMKilled|CrashLoopBackOff|ImagePullBackOff|ErrImagePull|HTTP_[45]\d{2})\b")


def normalize_symptom_text(
    text: str | None,
    *,
    strip_remediation: bool = True,
) -> tuple[str, list[str], bool]:
    """Return (normalized_text, tokens, had_only_generic_remediation).

    Preserves technical tokens (hosts like web-03/web-04, HTTP codes 401/503,
    ports, error codes, negations like 'no'/'not').
    """
    if not text:
        return "", [], False

    cleaned = str(sanitize_payload(text))[:MAX_NORM_CHARS]
    cleaned = unicodedata.normalize("NFKC", cleaned).casefold()

    had_remediation = bool(_GENERIC_REMEDIATION_RE.search(cleaned))
    if strip_remediation:
        cleaned = _GENERIC_REMEDIATION_RE.sub(" ", cleaned)

    cleaned = _PUNCT_RE.sub(" ", cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    if not cleaned:
        return "", [], had_remediation

    for pattern, repl in _SYNONYMS:
        cleaned = pattern.sub(repl, cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()

    raw_tokens = _TOKEN_RE.findall(cleaned)
    tokens: list[str] = []
    for tok in raw_tokens:
        stripped = tok.strip(".:/-")
        if not stripped:
            continue
        if stripped in _STOP_WORDS:
            continue
        tokens.append(stripped)

    return cleaned, tokens, (had_remediation and not tokens)


def extract_technical_codes(text: str | None) -> tuple[list[str], list[str]]:
    """Extract sorted unique (error_codes, http_status_codes) preserving distinctions."""
    if not text:
        return [], []
    sanitized = str(sanitize_payload(text))[:MAX_NORM_CHARS]
    errors = sorted({m.group(1).upper() for m in _ERROR_CODE_RE.finditer(sanitized)})
    http_codes: set[str] = set()
    for m in _HTTP_CODE_RE.finditer(sanitized):
        code = m.group(1) or m.group(2)
        if code:
            http_codes.add(code)
    return errors, sorted(http_codes)
