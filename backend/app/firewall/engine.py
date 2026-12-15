"""5-step security firewall pipeline: Kill Switch -> Scanner -> HITL Replay -> Tool/SQL AST -> Audit Chain.
Called by routes/evaluate.py for /v1/* requests and routes/assistant.py for AI playground actions."""

import json
import time
from dataclasses import dataclass, field, replace
from typing import Any

from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.firewall.approvals import consume_approved_request, create_pending_approval, extract_sql
from app.firewall.audit import append_audit_log
from app.firewall.kill_switch import is_killed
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


def evaluate_request(db: Session, policy: PolicyConfig, req: ToolCallInput, *, record_audit: bool = True) -> GuardVerdict:
    """Run the 5-step firewall pipeline sequentially and log the result."""
    started = time.perf_counter()

    # Step 1: Global Kill Switch blocks everything immediately when ON.
    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active")
        return _finalize(db, req, GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding]), started, record_audit)

    # Step 2: Scan user prompt and arguments for prompt injection, secrets, or PII.
    targets = ([("input_text", req.input_text)] if req.input_text else []) + _collect_text_fields(req.arguments)
    findings = [hit for field, val in targets for hit in scan_input_text(val, policy.scanners, field=field)]
    if findings:
        return _finalize(db, req, GuardVerdict("BLOCKED", findings[0].rule_id, findings[0].message, findings=findings), started, record_audit)

    # Step 3: Verify SHA-256 fingerprint and consume single-use approval if approval_id is passed.
    if req.approval_id is not None:
        ok, msg = consume_approved_request(db, approval_id=req.approval_id, tool_name=req.tool_name, arguments=req.arguments)
        if ok:
            return _finalize(db, req, GuardVerdict("ALLOWED", "HITL_GRANT_CONSUMED", msg, sanitized_arguments=dict(req.arguments), approval_id=req.approval_id), started, record_audit)
        finding = ScanFinding("approvals", "HITL_INVALID_APPROVAL", "high", msg)
        return _finalize(db, req, GuardVerdict("BLOCKED", "HITL_INVALID_APPROVAL", msg, findings=[finding], approval_id=req.approval_id), started, record_audit)

    # Step 4: Check tool allowlist and parse SQL AST (or pause as PENDING if HITL rule matches).
    allowed, rule, reason, sanitized = _check_tool_and_sql(policy, req)
    if not allowed:
        intercept_rules = {r.strip().upper() for r in policy.approvals.intercept_rules}
        if policy.approvals.enabled and rule.upper() in intercept_rules:
            pending = create_pending_approval(
                db, protocol=req.protocol, tool_name=req.tool_name, actor=req.actor,
                input_text=req.input_text, arguments=req.arguments, rule_triggered=rule, reason=reason,
            )
            return _finalize(db, req, GuardVerdict("REQUIRE_APPROVAL", rule, reason, approval_id=pending.id), started, record_audit)
        finding = ScanFinding("firewall", rule, "high", reason)
        decision = "REQUIRE_APPROVAL" if rule == "TOOL_REQUIRE_APPROVAL" else "BLOCKED"
        return _finalize(db, req, GuardVerdict(decision, rule, reason, findings=[finding]), started, record_audit)

    # Step 5: Allow and save to the tamper-evident SHA-256 audit log.
    return _finalize(db, req, GuardVerdict("ALLOWED", "NONE", "Allowed", sanitized_arguments=sanitized), started, record_audit)


def scan_outbound_output(
    db: Session,
    policy: PolicyConfig,
    output_text: str,
    *,
    req: ToolCallInput | None = None,
    record_audit: bool = True,
) -> GuardVerdict:
    """Check outbound tool output for leaked secrets or PII."""
    started = time.perf_counter()
    audit_req = req or ToolCallInput(tool_name="output_scan")

    if is_killed(db):
        finding = ScanFinding("kill_switch", "KILL_SWITCH_ACTIVE", "critical", "Global kill switch is active", field="output")
        return _finalize(db, audit_req, GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", finding.message, findings=[finding]), started, record_audit)

    findings = scan_output_text(output_text, policy.scanners)
    if findings:
        return _finalize(db, audit_req, GuardVerdict("BLOCKED", findings[0].rule_id, findings[0].message, findings=findings), started, record_audit)
    return _finalize(db, audit_req, GuardVerdict("ALLOWED", "NONE", "Allowed"), started, record_audit)
