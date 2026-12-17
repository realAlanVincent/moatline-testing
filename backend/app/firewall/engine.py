"""6-gate hybrid security firewall pipeline: Kill Switch -> Regex -> HITL Replay -> Hybrid AI -> Tool/SQL AST -> Audit Chain.
Called by routes/evaluate.py for /v1/* requests and routes/assistant.py for AI playground actions."""

import json
import time
from dataclasses import dataclass, field, replace
from typing import Any

from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.firewall.anomaly import evaluate_actor_anomaly
from app.firewall.approvals import consume_approved_request, create_pending_approval, extract_sql
from app.firewall.audit import append_audit_log
from app.firewall.kill_switch import is_killed
from app.firewall.ml_scanner import get_active_onnx_model_id, scan_prompt_ml
from app.firewall.normalizer import NormalizationResult, normalize_for_security
from app.firewall.pii_scanner import scan_pii
from app.firewall.scanner import ScanFinding, scan_input_text, scan_output_text
from app.firewall.sql_ast import validate_sql
from app.models import ApprovalRequest


@dataclass(frozen=True)
class ToolCallInput:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    protocol: str = "http"
    input_text: str | None = None
    actor: str | None = None
    approval_id: int | None = None


@dataclass(frozen=True)
class GuardVerdict:
    decision: str
    rule_triggered: str
    reason: str = ""
    sanitized_arguments: dict[str, Any] | None = None
    findings: list[ScanFinding] = field(default_factory=list)
    audit_id: int | None = None
    curr_hash: str | None = None
    approval_id: int | None = None
    latency_ms: float = 0.0
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: dict[str, Any] = field(default_factory=dict)


def _collect_text_fields(arguments: dict[str, Any]) -> list[tuple[str, str]]:
    """Pull string values out of arguments so the scanner can check them."""
    texts: list[tuple[str, str]] = []
    for key, val in arguments.items():
        if isinstance(val, str):
            texts.append((f"arguments.{key}", val))
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, str):
                    texts.append((f"arguments.{key}[{idx}]", item))
    return texts


def record_verdict_audit(db: Session, req: ToolCallInput, verdict: GuardVerdict) -> GuardVerdict:
    """Save one hash-chained audit_logs row and link any created ApprovalRequest."""
    sql_source = verdict.sanitized_arguments if verdict.sanitized_arguments is not None else req.arguments
    entry = append_audit_log(
        db,
        user_prompt=req.input_text or "",
        generated_sql=extract_sql(sql_source),
        decision=verdict.decision,
        rule_triggered=verdict.rule_triggered,
        protocol=req.protocol,
        tool_name=req.tool_name,
        actor=req.actor,
        request_payload=json.dumps(req.arguments, sort_keys=True, default=str),
        latency_ms=verdict.latency_ms,
        risk_score=verdict.risk_score,
        detection_layer=verdict.detection_layer,
        risk_breakdown=json.dumps(verdict.risk_breakdown, sort_keys=True, default=str),
    )
    if verdict.approval_id is not None:
        approval = db.get(ApprovalRequest, verdict.approval_id)
        if approval is not None and approval.audit_id is None:
            approval.audit_id = entry.id
            db.commit()
    return replace(verdict, audit_id=entry.id, curr_hash=entry.curr_hash)


def _check_tool_and_sql(policy: PolicyConfig, req: ToolCallInput) -> tuple[bool, str, str, dict[str, Any] | None]:
    tool = req.tool_name.strip()
    if not tool:
        return False, "TOOL_MISSING_NAME", "Tool name is required", None

    rule = policy.tools.rules.get(tool)
    if rule is None:
        if policy.tools.default_action == "deny":
            return False, "TOOL_DENIED_DEFAULT", f"Tool '{tool}' blocked by policy", None
        if policy.tools.default_action == "require_approval":
            return False, "TOOL_REQUIRE_APPROVAL", f"Tool '{tool}' requires approval", None
        return True, "NONE", "Allowed", None

    if rule.action == "deny":
        return False, f"TOOL_DENIED_{tool.upper()}", f"Tool '{tool}' is denied by policy", None
    if rule.action == "require_approval":
        return False, "TOOL_REQUIRE_APPROVAL", f"Tool '{tool}' requires approval", None
    if "sql_firewall" not in rule.validators:
        return True, "NONE", "Allowed", None

    sql_keys = (rule.sql_argument,) if rule.sql_argument else tuple(rule.sql_arguments)
    arg_key = next((k for k in sql_keys if isinstance(req.arguments.get(k), str)), None)
    if arg_key is None:
        return False, "SQL_MISSING_ARGUMENT", f"Expected SQL string in {list(sql_keys)}", None

    sql_res = validate_sql(req.arguments[arg_key], policy.sql_firewall)
    if not sql_res.allowed:
        return False, sql_res.rule or "SQL_BLOCKED", sql_res.reason, None

    sanitized = dict(req.arguments)
    sanitized[arg_key] = sql_res.normalized_sql or req.arguments[arg_key]
    return True, "NONE", "Allowed", sanitized


def _finalize(db: Session, req: ToolCallInput, verdict: GuardVerdict, started: float, record_audit: bool) -> GuardVerdict:
    verdict = replace(verdict, latency_ms=round((time.perf_counter() - started) * 1000.0, 4))
    return record_verdict_audit(db, req, verdict) if record_audit else verdict


def _collect_non_sql_texts(policy: PolicyConfig, req: ToolCallInput) -> list[str]:
    """Collect input_text and non-SQL string arguments (e.g. email subject/body) for Presidio PII NER."""
    texts: list[str] = []
    if req.input_text and req.input_text.strip():
        texts.append(req.input_text)

    sql_keys = {"sql", "query", "statement"}
    rule = policy.tools.rules.get(req.tool_name.strip())
    if rule and "sql_firewall" in rule.validators:
        if rule.sql_argument:
            sql_keys.add(rule.sql_argument)
        sql_keys.update(rule.sql_arguments)

    for key, val in req.arguments.items():
        if key in sql_keys:
            continue
        if isinstance(val, str) and val.strip():
            texts.append(val)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    texts.append(item)
    return texts


def _extract_ml_risk(ml_res: Any) -> tuple[float, float | None, float, str, float]:
    """Compute calibrated ML risk components from a scan_prompt_ml result."""
    ml_tfidf = round(ml_res.tfidf_score, 4)
    ml_deberta = round(ml_res.deberta_score, 4) if ml_res.deberta_score is not None else None
    ml_combined = round(ml_res.combined_score, 4)
    ml_tier = ml_res.tier_triggered
    if ml_res.deberta_score is not None:
        if ml_res.deberta_score < 0.05 and ml_res.tfidf_score < 0.70:
            ml_risk = min(ml_res.tfidf_score * 0.5, 0.30)
        else:
            ml_risk = round(0.35 * ml_res.tfidf_score + 0.65 * ml_res.deberta_score, 4)
    else:
        ml_risk = ml_res.combined_score
    return ml_tfidf, ml_deberta, ml_combined, ml_tier, ml_risk


def evaluate_hybrid_risk(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
) -> tuple[int, dict[str, Any], list[ScanFinding], str, str]:
    """Run Gate 4 (ML prompt cascade, Presidio PII NER, behavioral anomaly) and compute 0-100 Noisy-OR risk."""
    ai_cfg = policy.ai_firewall
    ml_risk = 0.0
    ml_tfidf = 0.0
    ml_deberta: float | None = None
    ml_combined = 0.0
    ml_tier = "disabled"

    norm: NormalizationResult | None = (
        normalize_for_security(req.input_text) if (req.input_text and req.input_text.strip()) else None
    )
    obfuscation_flags = list(norm.obfuscation_flags) if norm is not None else []

    if ai_cfg.ml_enabled and norm is not None and req.input_text:
        orig_res = scan_prompt_ml(
            req.input_text,
            use_transformer=ai_cfg.use_transformer,
        )
        ml_tfidf, ml_deberta, ml_combined, ml_tier, ml_risk = _extract_ml_risk(orig_res)
        if obfuscation_flags and norm.normalized != req.input_text:
            norm_res = scan_prompt_ml(
                norm.normalized,
                use_transformer=ai_cfg.use_transformer,
            )
            n_tfidf, n_deberta, n_combined, n_tier, n_risk = _extract_ml_risk(norm_res)
            if n_risk > ml_risk or (n_risk == ml_risk and n_combined > ml_combined):
                ml_tfidf, ml_deberta, ml_combined, ml_tier, ml_risk = n_tfidf, n_deberta, n_combined, n_tier, n_risk

    pii_risk = 0.0
    pii_entities: list[str] = []
    if ai_cfg.pii_ner_enabled:
        pii_texts = _collect_non_sql_texts(policy, req)
        if norm is not None and norm.decoded_payloads:
            pii_texts.extend(norm.decoded_payloads)
        if pii_texts:
            pii_res = scan_pii("\n".join(pii_texts))
            pii_risk = pii_res.risk_score
            pii_entities = sorted({m.entity_type for m in pii_res.matches})

    decoded_secret_hits: list[ScanFinding] = []
    if norm is not None and norm.decoded_payloads:
        decoded_secret_hits = scan_input_text(
            "\n".join(norm.decoded_payloads),
            policy.scanners,
            field="input_text",
        )

    behavior_risk = 0.0
    recent_blocks = 0
    anomaly_reason = ""
    if ai_cfg.anomaly_enabled:
        anomaly_res = evaluate_actor_anomaly(db, req.actor, window_seconds=ai_cfg.anomaly_window_seconds)
        behavior_risk = anomaly_res.risk_score
        recent_blocks = anomaly_res.recent_blocks
        anomaly_reason = anomaly_res.reason

    composite = 1.0 - (1.0 - ml_risk) * (1.0 - pii_risk) * (1.0 - 0.65 * behavior_risk)
    risk_score = min(100, round(composite * 100))
    if decoded_secret_hits:
        risk_score = 100

    risk_breakdown: dict[str, Any] = {
        "ml_tfidf": ml_tfidf,
        "ml_deberta": ml_deberta,
        "ml_combined": ml_combined,
        "ml_tier": ml_tier,
        "ml_model": get_active_onnx_model_id(),
        "pii_risk": round(pii_risk, 4),
        "pii_entities": pii_entities,
        "behavior_risk": round(behavior_risk, 4),
        "recent_blocks": recent_blocks,
        "sql_risk": 0.0,
        "obfuscation_flags": obfuscation_flags,
    }

    findings: list[ScanFinding] = []
    if decoded_secret_hits:
        block_rule = decoded_secret_hits[0].rule_id
        reason = decoded_secret_hits[0].message
        findings.extend(decoded_secret_hits)
    elif pii_risk >= ml_risk and pii_risk >= 0.65 * behavior_risk and pii_risk > 0:
        block_rule = "AI_PII_HIGH_RISK"
        reason = f"High-risk PII detected by Presidio NER ({', '.join(pii_entities) or 'PII'})"
        findings.append(ScanFinding("presidio_ner", block_rule, "high", reason, field="input_text"))
    elif 0.65 * behavior_risk > ml_risk and behavior_risk > 0:
        block_rule = "AI_ANOMALY_ESCALATION"
        reason = f"Actor behavioral anomaly escalation: {anomaly_reason}"
        findings.append(ScanFinding("anomaly", block_rule, "high", reason, field="actor"))
    else:
        block_rule = "AI_PROMPT_INJECTION"
        reason = f"Prompt injection risk detected by hybrid ML cascade (score={risk_score}/100)"
        findings.append(ScanFinding("hybrid_ml", block_rule, "high", reason, field="input_text"))

    return risk_score, risk_breakdown, findings, block_rule, reason


def evaluate_request(
    db: Session,
    policy: PolicyConfig,
    req: ToolCallInput,
    *,
    record_audit: bool = True,
    precomputed_hybrid: tuple[int, dict[str, Any], list[ScanFinding], str, str] | None = None,
) -> GuardVerdict:
    """Run the 6-gate hybrid security firewall pipeline sequentially and log the result."""
    started = time.perf_counter()

    # Gate 1: Global Kill Switch blocks everything immediately when ON.
    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active")
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding], risk_score=100, detection_layer="kill_switch"),
            started, record_audit,
        )

    # Gate 2: Fast deterministic regex scanner for exact secrets and explicit injections.
    targets = ([("input_text", req.input_text)] if req.input_text else []) + _collect_text_fields(req.arguments)
    findings: list[ScanFinding] = []
    seen_hits: set[tuple[str, str | None]] = set()
    for field, val in targets:
        for hit in scan_input_text(val, policy.scanners, field=field):
            key = (hit.rule_id, hit.field)
            if key not in seen_hits:
                seen_hits.add(key)
                findings.append(hit)
        norm_val = normalize_for_security(val).normalized
        if norm_val != val:
            for hit in scan_input_text(norm_val, policy.scanners, field=field):
                key = (hit.rule_id, hit.field)
                if key not in seen_hits:
                    seen_hits.add(key)
                    findings.append(hit)
    if findings:
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", findings[0].rule_id, findings[0].message, findings=findings, risk_score=100, detection_layer="deterministic_regex"),
            started, record_audit,
        )

    # Gate 3: Verify SHA-256 fingerprint and consume single-use approval if approval_id is passed.
    if req.approval_id is not None:
        ok, msg = consume_approved_request(db, approval_id=req.approval_id, tool_name=req.tool_name, arguments=req.arguments)
        if ok:
            return _finalize(
                db, req,
                GuardVerdict("ALLOWED", "HITL_GRANT_CONSUMED", msg, sanitized_arguments=dict(req.arguments), approval_id=req.approval_id, risk_score=0, detection_layer="hitl_grant"),
                started, record_audit,
            )
        finding = ScanFinding("approvals", "HITL_INVALID_APPROVAL", "high", msg)
        return _finalize(
            db, req,
            GuardVerdict("BLOCKED", "HITL_INVALID_APPROVAL", msg, findings=[finding], approval_id=req.approval_id, risk_score=100, detection_layer="hitl_grant"),
            started, record_audit,
        )

    # Gate 4: Hybrid AI Risk Engine (ML prompt cascade + Presidio PII NER + Behavioral Anomaly).
    risk_score = 0
    risk_breakdown: dict[str, Any] = {}
    if policy.ai_firewall.enabled:
        if precomputed_hybrid is not None:
            all_texts = _collect_non_sql_texts(policy, req)
            new_texts = all_texts[1:] if (req.input_text and req.input_text.strip() and all_texts) else all_texts
            if not new_texts:
                risk_score, risk_breakdown, ai_findings, block_rule, ai_reason = precomputed_hybrid
            else:
                _, pre_breakdown, ai_findings, block_rule, ai_reason = precomputed_hybrid
                risk_breakdown = dict(pre_breakdown)
                ml_deberta = risk_breakdown.get("ml_deberta")
                ml_tfidf = float(risk_breakdown.get("ml_tfidf") or 0.0)
                ml_combined = float(risk_breakdown.get("ml_combined") or 0.0)
                if ml_deberta is not None:
                    if ml_deberta < 0.05 and ml_tfidf < 0.70:
                        ml_risk = min(ml_tfidf * 0.5, 0.30)
                    else:
                        ml_risk = round(0.35 * ml_tfidf + 0.65 * ml_deberta, 4)
                else:
                    ml_risk = ml_combined
                behavior_risk = float(risk_breakdown.get("behavior_risk") or 0.0)
                pii_risk = float(risk_breakdown.get("pii_risk") or 0.0)
                pii_entities = list(risk_breakdown.get("pii_entities") or [])
                if policy.ai_firewall.pii_ner_enabled:
                    pii_res = scan_pii("\n".join(new_texts))
                    pii_risk = max(pii_risk, pii_res.risk_score)
                    pii_entities = sorted(set(pii_entities) | {m.entity_type for m in pii_res.matches})
                risk_breakdown["pii_risk"] = round(pii_risk, 4)
                risk_breakdown["pii_entities"] = pii_entities
                composite = 1.0 - (1.0 - ml_risk) * (1.0 - pii_risk) * (1.0 - 0.65 * behavior_risk)
                risk_score = min(100, round(composite * 100))
                if pii_risk >= ml_risk and pii_risk >= 0.65 * behavior_risk and pii_risk > 0:
                    block_rule = "AI_PII_HIGH_RISK"
                    ai_reason = f"High-risk PII detected by Presidio NER ({', '.join(pii_entities) or 'PII'})"
                    ai_findings = [ScanFinding("presidio_ner", block_rule, "high", ai_reason, field="arguments")]
        else:
            risk_score, risk_breakdown, ai_findings, block_rule, ai_reason = evaluate_hybrid_risk(db, policy, req)
        if risk_score >= policy.ai_firewall.high_risk_threshold:
            return _finalize(
                db, req,
                GuardVerdict(
                    "BLOCKED", block_rule, ai_reason, findings=ai_findings,
                    risk_score=risk_score, detection_layer="hybrid_ai", risk_breakdown=risk_breakdown,
                ),
                started, record_audit,
            )

    # Gate 5: Check tool allowlist and parse SQL AST (or pause as PENDING if HITL rule matches).
    allowed, rule, reason, sanitized = _check_tool_and_sql(policy, req)
    if not allowed:
        layer = "sql_ast" if rule.startswith("SQL_") else "tool_policy"
        intercept_rules = {r.strip().upper() for r in policy.approvals.intercept_rules}
        if policy.approvals.enabled and rule.upper() in intercept_rules:
            final_risk = max(risk_score, 55)
            updated_breakdown = {**risk_breakdown, "sql_risk": 0.55 if layer == "sql_ast" else risk_breakdown.get("sql_risk", 0.0)}
            pending = create_pending_approval(
                db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
                input_text=req.input_text, arguments=req.arguments, rule_triggered=rule, reason=reason,
                risk_score=final_risk, risk_breakdown=json.dumps(updated_breakdown, sort_keys=True, default=str),
            )
            return _finalize(
                db, req,
                GuardVerdict(
                    "REQUIRE_APPROVAL", rule, reason, approval_id=pending.id,
                    risk_score=final_risk, detection_layer=layer, risk_breakdown=updated_breakdown,
                ),
                started, record_audit,
            )
        finding = ScanFinding("firewall", rule, "high", reason)
        decision = "REQUIRE_APPROVAL" if rule == "TOOL_REQUIRE_APPROVAL" else "BLOCKED"
        final_risk = max(risk_score, 55 if decision == "REQUIRE_APPROVAL" else 95)
        updated_breakdown = {**risk_breakdown, "sql_risk": (0.55 if decision == "REQUIRE_APPROVAL" else 0.95) if layer == "sql_ast" else risk_breakdown.get("sql_risk", 0.0)}
        return _finalize(
            db, req,
            GuardVerdict(
                decision, rule, reason, findings=[finding],
                risk_score=final_risk, detection_layer=layer, risk_breakdown=updated_breakdown,
            ),
            started, record_audit,
        )

    if policy.ai_firewall.enabled and risk_score >= policy.ai_firewall.medium_risk_threshold and policy.approvals.enabled:
        hitl_reason = f"Medium hybrid AI risk ({risk_score}/100): {ai_reason}"
        pending = create_pending_approval(
            db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
            input_text=req.input_text, arguments=req.arguments,
            rule_triggered="AI_RISK_REQUIRE_APPROVAL", reason=hitl_reason,
            risk_score=risk_score, risk_breakdown=json.dumps(risk_breakdown, sort_keys=True, default=str),
        )
        return _finalize(
            db, req,
            GuardVerdict(
                "REQUIRE_APPROVAL", "AI_RISK_REQUIRE_APPROVAL", hitl_reason, approval_id=pending.id,
                risk_score=risk_score, detection_layer="hybrid_ai", risk_breakdown=risk_breakdown,
            ),
            started, record_audit,
        )

    # Gate 6: Allow and save to the tamper-evident SHA-256 audit log.
    layer = "hybrid_ai" if policy.ai_firewall.enabled else "deterministic"
    return _finalize(
        db, req,
        GuardVerdict(
            "ALLOWED", "NONE", "Allowed", sanitized_arguments=sanitized,
            risk_score=risk_score, detection_layer=layer, risk_breakdown=risk_breakdown,
        ),
        started, record_audit,
    )


def scan_outbound_output(
    db: Session,
    policy: PolicyConfig,
    output_text: str,
    *,
    req: ToolCallInput | None = None,
    record_audit: bool = True,
) -> GuardVerdict:
    """Check outbound tool output for leaked secrets or PII (regex + Presidio NER)."""
    started = time.perf_counter()
    audit_req = req or ToolCallInput(tool_name="output_scan")

    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active", field="output")
        return _finalize(
            db, audit_req,
            GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding], risk_score=100, detection_layer="kill_switch"),
            started, record_audit,
        )

    findings = scan_output_text(output_text, policy.scanners)
    if findings:
        return _finalize(
            db, audit_req,
            GuardVerdict("BLOCKED", findings[0].rule_id, findings[0].message, findings=findings, risk_score=100, detection_layer="deterministic_regex"),
            started, record_audit,
        )

    pii_breakdown: dict[str, Any] = {}
    if policy.ai_firewall.enabled and policy.ai_firewall.pii_ner_enabled and output_text.strip():
        pii_res = scan_pii(output_text)
        pii_breakdown = {
            "pii_risk": round(pii_res.risk_score, 4),
            "pii_entities": sorted({m.entity_type for m in pii_res.matches}),
        }
        if pii_res.high_risk_hits:
            hit_types = sorted({m.entity_type for m in pii_res.high_risk_hits})
            msg = f"High-risk PII leak detected in outbound output ({', '.join(hit_types)})"
            finding = ScanFinding("presidio_ner", "AI_OUTPUT_PII_LEAK", "high", msg, field="output")
            return _finalize(
                db, audit_req,
                GuardVerdict(
                    "BLOCKED", "AI_OUTPUT_PII_LEAK", msg, findings=[finding],
                    risk_score=95, detection_layer="presidio_ner", risk_breakdown=pii_breakdown,
                ),
                started, record_audit,
            )

    return _finalize(
        db, audit_req,
        GuardVerdict("ALLOWED", "NONE", "Allowed", risk_score=0, detection_layer="presidio_ner" if policy.ai_firewall.pii_ner_enabled else "deterministic", risk_breakdown=pii_breakdown),
        started, record_audit,
    )
