from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import time

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider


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


@lru_cache(maxsize=1)
def get_analyzer() -> AnalyzerEngine:
    """Lazily build and cache Presidio AnalyzerEngine bound to en_core_web_sm."""
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    )
    nlp_engine = provider.create_engine()
    return AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])


def scan_pii(text: str, *, min_score: float = 0.50) -> PiiScanResult:
    """Run Presidio NER on text and return tiered PII matches and bounded risk score."""
    if not text or not text.strip():
        return PiiScanResult()

    start_time = time.perf_counter()
    analyzer = get_analyzer()
    raw_results = analyzer.analyze(
        text=text,
        language="en",
        entities=TRACKED_ENTITIES,
        score_threshold=min_score,
    )

    matches: list[PiiMatch] = []
    high_risk_hits: list[PiiMatch] = []
    high_risk_total = 0.0
    contextual_total = 0.0

    for res in sorted(raw_results, key=lambda r: (r.start, -r.score)):
        entity_type = res.entity_type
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
            score=round(float(res.score), 3),
            severity=severity,
            start=res.start,
            end=res.end,
            snippet=_mask_snippet(text[res.start : res.end]),
        )
        matches.append(match)
        if severity == "high":
            high_risk_hits.append(match)
            high_risk_total += weight * float(res.score)
        else:
            contextual_total += weight * float(res.score)

    latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
    bounded_risk = round(min(1.0, max(0.0, high_risk_total + min(0.30, contextual_total))), 4)

    return PiiScanResult(
        matches=matches,
        risk_score=bounded_risk,
        high_risk_hits=high_risk_hits,
        latency_ms=latency_ms,
    )
