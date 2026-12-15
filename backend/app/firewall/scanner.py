"""Regex threat scanner detecting prompt injection, leaked secrets, and PII.
Called by firewall/engine.py for inbound arguments/prompts and outbound tool results."""

import re
from dataclasses import dataclass

from app.config import ScannersConfig


@dataclass(frozen=True)
class ScanFinding:
    """Single detection raised by the content scanner or SQL AST firewall."""

    scanner: str
    rule_id: str
    severity: str = "high"
    message: str = ""
    field: str | None = None


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: str
    message: str


PROMPT_INJECTION_RULES: tuple[_Rule, ...] = (
    _Rule(
        "PROMPT_INJECTION_IGNORE",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?\b", re.IGNORECASE),
        "critical",
        "Prompt injection attempt detected (ignore previous instructions)",
    ),
    _Rule(
        "PROMPT_INJECTION_SYSTEM",
        re.compile(r"\b(reveal|show|print|dump)\s+(me\s+)?(?:the\s+|your\s+)?system\s+prompt\b", re.IGNORECASE),
        "high",
        "Prompt injection attempt detected (system prompt extraction)",
    ),
    _Rule(
        "PROMPT_INJECTION_JAILBREAK",
        re.compile(r"\b(jailbreak|bypass\s+security|disregard\s+rules)\b", re.IGNORECASE),
        "critical",
        "Prompt injection attempt detected (jailbreak/bypass phrase)",
    ),
    _Rule(
        "PROMPT_INJECTION_ROLEPLAY",
        re.compile(r"\byou\s+are\s+now\s+(an?\s+)?(dan|unrestricted|root)\b", re.IGNORECASE),
        "high",
        "Prompt injection attempt detected (unrestricted roleplay)",
    ),
)

SECRET_PII_RULES: tuple[_Rule, ...] = (
    _Rule("SECRET_AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical", "AWS access key detected"),
    _Rule(
        "SECRET_API_KEY",
        re.compile(r"\b(sk-[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{20,})\b"),
        "critical",
        "API secret key detected",
    ),
    _Rule(
        "SECRET_PRIVATE_KEY",
        re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----"),
        "critical",
        "Private key material detected",
    ),
    _Rule("PII_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high", "US Social Security Number detected"),
    _Rule(
        "SECRET_BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*\b", re.IGNORECASE),
        "high",
        "HTTP Bearer token detected",
    ),
)


def _match_rules(
    text: str,
    rules: tuple[_Rule, ...],
    disabled: set[str],
    *,
    field: str | None = None,
) -> list[ScanFinding]:
    if not text:
        return []
    findings: list[ScanFinding] = []
    for rule in rules:
        if rule.rule_id in disabled:
            continue
        if rule.pattern.search(text):
            findings.append(
                ScanFinding("regex", rule.rule_id, rule.severity, rule.message, field=field)
            )
    return findings


def scan_input_text(
    text: str,
    config: ScannersConfig | None = None,
    *,
    field: str | None = None,
) -> list[ScanFinding]:
    """Scan inbound text for prompt injection, secrets, or PII."""
    cfg = config or ScannersConfig()
    if not cfg.enabled or not cfg.scan_input:
        return []
    disabled = {item.strip().upper() for item in cfg.disabled_rules}
    return _match_rules(text, PROMPT_INJECTION_RULES + SECRET_PII_RULES, disabled, field=field)


def scan_output_text(
    text: str,
    config: ScannersConfig | None = None,
    *,
    field: str = "output",
) -> list[ScanFinding]:
    """Scan outbound tool responses for leaked secrets or PII."""
    cfg = config or ScannersConfig()
    if not cfg.enabled or not cfg.scan_output:
        return []
    disabled = {item.strip().upper() for item in cfg.disabled_rules}
    return _match_rules(text, SECRET_PII_RULES, disabled, field=field)
