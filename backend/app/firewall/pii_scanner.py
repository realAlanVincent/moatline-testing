from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import logging
import os
import re
import time
from typing import Any

logger = logging.getLogger(__name__)


HIGH_RISK_ENTITIES: dict[str, float] = {
    "CREDIT_CARD": 1.0,
    "US_SSN": 1.0,
    "IBAN_CODE": 0.95,
    "US_BANK_NUMBER": 0.95,
    "US_PASSPORT": 0.95,
    "CRYPTO": 0.90,
    "PHONE_NUMBER": 0.85,
    "IP_ADDRESS": 0.85,
}

CONTEXTUAL_ENTITIES: dict[str, float] = {
    "PERSON": 0.15,
    "EMAIL_ADDRESS": 0.15,
    "LOCATION": 0.15,
}

TRACKED_ENTITIES: list[str] = list(HIGH_RISK_ENTITIES.keys()) + list(CONTEXTUAL_ENTITIES.keys())


@dataclass(frozen=True)
class PiiMatch:
    """Single PII entity detected by Presidio."""

    entity_type: str
    score: float
    severity: str
    start: int
    end: int
    snippet: str


@dataclass(frozen=True)
class PiiScanResult:
    """Structured output of a Presidio PII scan."""

    matches: list[PiiMatch] = field(default_factory=list)
    risk_score: float = 0.0
    high_risk_hits: list[PiiMatch] = field(default_factory=list)
    latency_ms: float = 0.0


def _mask_snippet(raw: str) -> str:
    """Partially mask sensitive text so raw PII is not echoed in logs."""
    cleaned = raw.strip()
    n = len(cleaned)
    if n <= 2:
        return "*" * n
    if n <= 6:
        return f"{cleaned[0]}{'*' * (n - 2)}{cleaned[-1]}"
    if n <= 10:
        return f"{cleaned[:2]}{'*' * (n - 4)}{cleaned[-2:]}"
    return f"{cleaned[:4]}{'*' * min(8, n - 8)}{cleaned[-4:]}"


_CC_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[ ]?(?:[A-Z0-9][ ]?){11,30}\b")
_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _luhn_valid(digits: str) -> bool:
    """Validate a digit string with the Luhn checksum algorithm."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _iban_valid(raw_iban: str) -> bool:
    """Validate an IBAN string using ISO 13616 mod-97."""
    iban = raw_iban.replace(" ", "").upper()
    if not (15 <= len(iban) <= 34) or not iban.isalnum():
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric) % 97 == 1


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    """Validate US SSN format, rejecting invalid SSA prefixes and dummy sequences."""
    if area in {"000", "666"} or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    full = f"{area}-{group}-{serial}"
    if full in {"123-45-6789", "111-11-1111", "222-22-2222", "333-33-3333"}:
        return False
    return True


def _scan_pii_fallback(text: str, min_score: float) -> list[tuple[str, float, int, int]]:
    """Pure-Python lightweight PII detector used when Presidio/spaCy are unavailable."""
    detections: list[tuple[str, float, int, int]] = []
    occupied: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied)

    def _add(entity_type: str, score: float, start: int, end: int) -> None:
        if score >= min_score and not _overlaps(start, end):
            detections.append((entity_type, score, start, end))
            occupied.append((start, end))

    for m in _CC_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if _luhn_valid(digits):
            _add("CREDIT_CARD", 0.95, m.start(), m.end())

    for m in _IBAN_RE.finditer(text):
        if _iban_valid(m.group(0)):
            _add("IBAN_CODE", 0.9, m.start(), m.end())

    for m in _SSN_RE.finditer(text):
        if _ssn_valid(m.group(1), m.group(2), m.group(3)):
            _add("US_SSN", 0.85, m.start(), m.end())

    for m in _IPV4_RE.finditer(text):
        _add("IP_ADDRESS", 0.8, m.start(), m.end())

    for m in _PHONE_RE.finditer(text):
        _add("PHONE_NUMBER", 0.75, m.start(), m.end())

    for m in _EMAIL_RE.finditer(text):
        _add("EMAIL_ADDRESS", 0.85, m.start(), m.end())

    return sorted(detections, key=lambda r: (r[2], -r[1]))


@lru_cache(maxsize=1)
def get_analyzer() -> Any:
    """Lazily build and cache Presidio AnalyzerEngine bound to en_core_web_sm."""
    if os.getenv("VERCEL"):
        raise RuntimeError("Presidio/spaCy analyzer is disabled in Vercel serverless mode.")

    from presidio_analyzer import AnalyzerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    )
    nlp_engine = provider.create_engine()
    return AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])


def scan_pii(text: str, *, min_score: float = 0.50) -> PiiScanResult:
    """Run Presidio NER (or pure-Python fallback) on text and return tiered PII matches."""
    if not text or not text.strip():
        return PiiScanResult()

    start_time = time.perf_counter()
    try:
        analyzer = get_analyzer()
        raw_results = analyzer.analyze(
            text=text,
            language="en",
            entities=TRACKED_ENTITIES,
            score_threshold=min_score,
        )
        candidates = [
            (res.entity_type, float(res.score), res.start, res.end)
            for res in sorted(raw_results, key=lambda r: (r.start, -r.score))
        ]
    except Exception as exc:
        logger.warning("Presidio analyzer unavailable, using pure-Python PII fallback: %s", exc)
        candidates = _scan_pii_fallback(text, min_score)

    matches: list[PiiMatch] = []
    high_risk_hits: list[PiiMatch] = []
    high_risk_total = 0.0
    contextual_total = 0.0

    for entity_type, score, start, end in candidates:
        if entity_type in HIGH_RISK_ENTITIES:
            severity = "high"
            weight = HIGH_RISK_ENTITIES[entity_type]
        elif entity_type in CONTEXTUAL_ENTITIES:
            severity = "contextual"
            weight = CONTEXTUAL_ENTITIES[entity_type]
        else:
            continue

        match = PiiMatch(
            entity_type=entity_type,
            score=round(score, 3),
            severity=severity,
            start=start,
            end=end,
            snippet=_mask_snippet(text[start:end]),
        )
        matches.append(match)
        if severity == "high":
            high_risk_hits.append(match)
            high_risk_total += weight * score
        else:
            contextual_total += weight * score

    latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
    bounded_risk = round(min(1.0, max(0.0, high_risk_total + min(0.30, contextual_total))), 4)

    return PiiScanResult(
        matches=matches,
        risk_score=bounded_risk,
        high_risk_hits=high_risk_hits,
        latency_ms=latency_ms,
    )
