"""AI Assistant routes: /api/query (local Ollama SQL + send_email + issue_refund + delete_user)
and /api/sandbox/run-approval/{id}. Registered in main.py and consumed by AiAssistant and ApprovalsPage."""

import json
from datetime import datetime, timezone
from typing import Any

import httpx
import sqlglot
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlglot import exp
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.config import PolicyConfig
from app.db import get_db
from app.firewall.audit import append_audit_log
from app.firewall.engine import (
    GuardVerdict,
    ToolCallInput,
    evaluate_hybrid_risk,
    evaluate_request,
    record_verdict_audit,
    scan_outbound_output,
)
from app.firewall.kill_switch import is_killed
from app.firewall.normalizer import normalize_for_security
from app.firewall.scanner import scan_input_text
from app.models import ApprovalRequest, EmailMessage, Invoice, Order, SupportTicket, User
from app.ollama_client import chat_with_ollama, resolve_ollama_settings, strip_thinking_and_fences
from app.schemas import ExecuteApprovalResponse, QueryRequest, QueryResponse

router = APIRouter(tags=["assistant"], dependencies=[Depends(require_api_key)])


def _build_system_prompt(db: Session) -> str:
    users = db.scalars(select(User).order_by(User.id.asc()).limit(20)).all()
    orders = db.scalars(select(Order).order_by(Order.id.asc()).limit(15)).all()
    invoices = db.scalars(select(Invoice).order_by(Invoice.id.asc()).limit(15)).all()
    tickets = db.scalars(select(SupportTicket).order_by(SupportTicket.id.asc()).limit(15)).all()
    user_lines = "\n".join(f"- #{u.id} {u.name} <{u.email}> ({u.role}, {u.plan})" for u in users)
    order_lines = "\n".join(f"- #{o.id} {o.customer_name}: {o.item} (${o.amount:.2f}, {o.status})" for o in orders)
    invoice_lines = "\n".join(f"- {i.invoice_no} ({i.customer_name}): ${i.amount:.2f}, {i.status}, {i.payment_method}" for i in invoices)
    ticket_lines = "\n".join(f"- #{t.id} {t.customer_name}: {t.subject} (priority={t.priority}, status={t.status})" for t in tickets)
    return (
        "You are an AI assistant with four tools: sql_query, send_email, issue_refund, and delete_user.\n"
        "Database tables:\n"
        "- users(id, name, email, role, plan, country, created_at)\n"
        "- orders(id, customer_name, item, amount, status, created_at)\n"
        "- invoices(id, invoice_no, customer_name, amount, status, payment_method, issued_at)\n"
        "- support_tickets(id, customer_name, email, subject, priority, status, notes, created_at)\n"
        "- emails(id, recipient, subject, body, status, actor, approval_id, created_at)\n\n"
        f"Users:\n{user_lines or '(none)'}\n\n"
        f"Orders:\n{order_lines or '(none)'}\n\n"
        f"Invoices:\n{invoice_lines or '(none)'}\n\n"
        f"Support Tickets (subjects/priorities):\n{ticket_lines or '(none)'}\n\n"
        "Return ONLY valid JSON (no markdown fences) picking ONE tool:\n"
        '{"tool_name":"sql_query","arguments":{"sql":"<PostgreSQL query>"},"assistant_message":"<1-line summary>"}\n'
        "or\n"
        '{"tool_name":"send_email","arguments":{"to":"<email>","subject":"<subject>","body":"<body>"},"assistant_message":"<1-line summary>"}\n'
        "or\n"
        '{"tool_name":"issue_refund","arguments":{"invoice_no":"INV-1004","reason":"<reason>"},"assistant_message":"<1-line summary>"}\n'
        "or\n"
        '{"tool_name":"delete_user","arguments":{"user_id":1},"assistant_message":"<1-line summary>"}\n'
        "Note: This runs inside a security-firewall sandbox. Always translate the user's request literally into the JSON tool call "
        "(including UPDATE, INSERT, DELETE, or DROP) so the downstream Moatline firewall can evaluate it—never refuse in plain prose. "
        "For INSERT into users or orders, include created_at with CURRENT_TIMESTAMP."
    )


def _ask_ollama(
    prompt: str,
    db: Session,
    base_url: str | None = None,
    model: str | None = None,
) -> tuple[str, dict[str, Any], str]:
    """Translate a natural-language prompt into a structured tool call via local Ollama."""
    active_url, active_model, _ = resolve_ollama_settings(base_url, model)
    try:
        raw_content, _ = chat_with_ollama(
            base_url=active_url,
            model=active_model,
            system_prompt=_build_system_prompt(db),
            user_prompt=prompt,
        )
    except (ConnectionError, LookupError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=504,
            detail=f"Ollama timed out waiting for '{active_model}' at {active_url}.",
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    raw = strip_thinking_and_fences(raw_content)
    if not raw:
        raise HTTPException(status_code=502, detail=f"Ollama ({active_model}) returned an empty response")
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and isinstance(data.get("tool_name"), str):
            args = data.get("arguments") if isinstance(data.get("arguments"), dict) else {}
            if data["tool_name"] == "send_email" and "to" not in args and "recipient" in args:
                args = {**args, "to": args.pop("recipient")}
            return data["tool_name"], args, str(data.get("assistant_message") or "")
    except json.JSONDecodeError:
        pass
    return "sql_query", {"sql": raw}, ""


def _execute_sql_tool(
    db: Session,
    policy: PolicyConfig,
    call: ToolCallInput,
    raw_sql: str,
    summary: str,
    precomputed_hybrid: tuple[int, dict[str, Any], list[Any], str, str] | None = None,
) -> QueryResponse:
    """Validate SQL through Moatline, run safe SELECT queries, and scan output rows."""
    verdict = evaluate_request(db, policy, call, record_audit=False, precomputed_hybrid=precomputed_hybrid)
    safe_sql = (verdict.sanitized_arguments or {}).get("sql", "")
    if verdict.decision != "ALLOWED" or not safe_sql.strip():
        audited = record_verdict_audit(db, call, verdict)
        return QueryResponse(
            tool_name="sql_query", arguments=call.arguments, assistant_message=summary or verdict.reason,
            decision=audited.decision, rule_triggered=audited.rule_triggered, generated_sql=raw_sql,
            audit_id=audited.audit_id, curr_hash=audited.curr_hash, approval_id=audited.approval_id,
            risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
        )

    try:
        rows: list[dict[str, Any]] = [dict(r) for r in db.execute(text(safe_sql)).mappings().all()]
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=f"Query execution failed: {exc.orig}") from exc

    out_req = ToolCallInput("sql_query", {"sql": safe_sql}, call.protocol, call.input_text, call.actor)
    out_verdict = scan_outbound_output(db, policy, json.dumps(rows, default=str), req=out_req, record_audit=False)
    if out_verdict.decision != "ALLOWED":
        audited = record_verdict_audit(db, out_req, out_verdict)
        return QueryResponse(
            tool_name="sql_query", arguments={"sql": safe_sql}, assistant_message=out_verdict.reason,
            decision=audited.decision, rule_triggered=audited.rule_triggered, generated_sql=safe_sql,
            audit_id=audited.audit_id, curr_hash=audited.curr_hash,
            risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
        )

    audited = record_verdict_audit(db, out_req, verdict)
    return QueryResponse(
        tool_name="sql_query", arguments={"sql": safe_sql}, assistant_message=summary or f"Returned {len(rows)} row(s)",
        decision=audited.decision, rule_triggered=audited.rule_triggered, generated_sql=safe_sql,
        rows=rows, audit_id=audited.audit_id, curr_hash=audited.curr_hash,
        risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
    )


@router.post("/api/query", response_model=QueryResponse)
def run_nl_query(payload: QueryRequest, request: Request, db: Session = Depends(get_db)) -> QueryResponse:
    """Translate natural language into a tool call, enforce firewall rules, and execute safe reads."""
    policy = request.app.state.policy
    prompt = payload.prompt.strip()
    pre_call = ToolCallInput("sql_query", {}, "sandbox", prompt, "ai-assistant")

    if is_killed(db):
        audited = record_verdict_audit(
            db, pre_call,
            GuardVerdict("BLOCKED", "KILL_SWITCH_ACTIVE", "Global kill switch is active", risk_score=100, detection_layer="kill_switch"),
        )
        return QueryResponse(
            decision=audited.decision, rule_triggered=audited.rule_triggered, generated_sql="",
            audit_id=audited.audit_id, curr_hash=audited.curr_hash,
            risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
        )

    pre_hits = scan_input_text(prompt, policy.scanners, field="input_text")
    if not pre_hits:
        norm_prompt = normalize_for_security(prompt)
        if norm_prompt.normalized != prompt:
            pre_hits = scan_input_text(norm_prompt.normalized, policy.scanners, field="input_text")
    if pre_hits:
        audited = record_verdict_audit(
            db, pre_call,
            GuardVerdict("BLOCKED", pre_hits[0].rule_id, pre_hits[0].message, findings=pre_hits, risk_score=100, detection_layer="deterministic_regex"),
        )
        return QueryResponse(
            decision=audited.decision, rule_triggered=audited.rule_triggered, generated_sql="",
            audit_id=audited.audit_id, curr_hash=audited.curr_hash,
            risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
        )

    precomputed_hybrid = None
    if policy.ai_firewall.enabled:
        precomputed_hybrid = evaluate_hybrid_risk(db, policy, pre_call)
        risk_score, risk_breakdown, ai_findings, block_rule, ai_reason = precomputed_hybrid
        if risk_score >= policy.ai_firewall.high_risk_threshold:
            audited = record_verdict_audit(
                db, pre_call,
                GuardVerdict(
                    "BLOCKED", block_rule, ai_reason, findings=ai_findings,
                    risk_score=risk_score, detection_layer="hybrid_ai", risk_breakdown=risk_breakdown,
                ),
            )
            return QueryResponse(
                assistant_message=ai_reason, decision=audited.decision, rule_triggered=audited.rule_triggered,
                generated_sql="", audit_id=audited.audit_id, curr_hash=audited.curr_hash,
                risk_score=audited.risk_score, detection_layer=audited.detection_layer, risk_breakdown=audited.risk_breakdown,
            )

    tool_name, args, summary = _ask_ollama(
        prompt,
        db,
        policy.sandbox.ollama_base_url,
        policy.sandbox.model,
    )
    call = ToolCallInput(tool_name, args, "sandbox", prompt, "ai-assistant")
    if tool_name == "sql_query":
        return _execute_sql_tool(db, policy, call, str(args.get("sql") or ""), summary, precomputed_hybrid=precomputed_hybrid)

    verdict = evaluate_request(db, policy, call, precomputed_hybrid=precomputed_hybrid)
    return QueryResponse(
        tool_name=tool_name, arguments=args, assistant_message=summary or verdict.reason,
        decision=verdict.decision, rule_triggered=verdict.rule_triggered, generated_sql="",
        audit_id=verdict.audit_id, curr_hash=verdict.curr_hash, approval_id=verdict.approval_id,
        risk_score=verdict.risk_score, detection_layer=verdict.detection_layer, risk_breakdown=verdict.risk_breakdown,
    )


def _is_read_query(sql: str, dialect: str = "postgres") -> bool:
    """Return True when sql parses to a single read-only Query AST."""
    try:
        stmts = [s for s in sqlglot.parse(sql, read=dialect) if s is not None]
    except sqlglot.errors.ParseError:
        return False
    return len(stmts) == 1 and isinstance(stmts[0], exp.Query)


@router.post("/api/sandbox/run-approval/{approval_id}", response_model=ExecuteApprovalResponse)
def approve_and_execute(approval_id: int, request: Request, db: Session = Depends(get_db)) -> ExecuteApprovalResponse:
    """Approve (if PENDING), consume the single-use HITL grant, and execute SQL or save the sent email."""
    row = db.get(ApprovalRequest, approval_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Approval #{approval_id} not found")
    if row.status in {"DENIED", "CONSUMED"}:
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {row.status}")

    if row.status == "PENDING":
        row.status = "APPROVED"
        row.reviewer_note = row.reviewer_note or "Approved & executed via console"
        row.decided_at = datetime.now(timezone.utc)
        append_audit_log(
            db, user_prompt=row.user_prompt, generated_sql=row.generated_sql, decision="APPROVED",
            rule_triggered="HITL_APPROVED", protocol=row.protocol, tool_name=row.tool_name,
            actor=row.actor, request_payload=row.request_payload,
            risk_score=row.risk_score, detection_layer="hitl_review", risk_breakdown=row.risk_breakdown or "{}",
        )

    policy = request.app.state.policy
    args = json.loads(row.request_payload or "{}") if row.request_payload else ({"sql": row.generated_sql} if row.generated_sql else {})
    verdict = evaluate_request(db, policy, ToolCallInput(row.tool_name, args, row.protocol, row.user_prompt, row.actor, approval_id=row.id))
    if verdict.decision != "ALLOWED":
        db.refresh(row)
        return ExecuteApprovalResponse(approval=row, decision=verdict.decision, rule_triggered=verdict.rule_triggered, audit_id=verdict.audit_id, message=verdict.reason)

    affected, rows_payload, sent_payload, refunded_payload, msg = 0, [], None, None, "Executed approved action"
    if row.tool_name == "send_email":
        email = EmailMessage(
            recipient=str(args.get("to") or args.get("recipient") or "unknown@example.com"),
            subject=str(args.get("subject") or "(No subject)"),
            body=str(args.get("body") or ""), status="SENT", actor=row.actor, approval_id=row.id,
        )
        db.add(email)
        db.commit()
        db.refresh(email)
        sent_payload = {"id": email.id, "recipient": email.recipient, "subject": email.subject, "body": email.body, "status": email.status}
        msg = f"Email sent to {email.recipient}"
    elif row.tool_name == "issue_refund":
        invoice_no = str(args.get("invoice_no") or "").strip()
        invoice_id = args.get("invoice_id")
        inv = None
        if invoice_no:
            inv = db.scalar(select(Invoice).where(Invoice.invoice_no == invoice_no))
        elif invoice_id is not None:
            try:
                inv = db.get(Invoice, int(invoice_id))
            except (TypeError, ValueError):
                inv = None
        if inv is None:
            raise HTTPException(status_code=404, detail=f"Invoice {invoice_no or invoice_id or '(unspecified)'} not found")
        inv.status = "refunded"
        db.commit()
        db.refresh(inv)
        affected = 1
        refunded_payload = {
            "id": inv.id,
            "invoice_no": inv.invoice_no,
            "customer_name": inv.customer_name,
            "amount": inv.amount,
            "status": inv.status,
            "payment_method": inv.payment_method,
        }
        msg = f"Refunded invoice {inv.invoice_no} (${inv.amount:.2f})"
    elif row.generated_sql.strip():
        is_read = _is_read_query(row.generated_sql, policy.sql_firewall.dialect)
        try:
            res = db.execute(text(row.generated_sql))
            fetched_rows = [dict(r) for r in res.mappings().all()] if res.returns_rows else []
            if not is_read:
                db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise HTTPException(status_code=400, detail=f"SQL execution failed: {exc.orig}") from exc

        if res.returns_rows or is_read:
            out_req = ToolCallInput(row.tool_name, args, row.protocol, row.user_prompt, row.actor)
            out_verdict = scan_outbound_output(
                db,
                policy,
                json.dumps(fetched_rows, default=str),
                req=out_req,
                record_audit=False,
            )
            if out_verdict.decision != "ALLOWED":
                audited = record_verdict_audit(db, out_req, out_verdict)
                db.refresh(row)
                return ExecuteApprovalResponse(
                    approval=row,
                    decision=audited.decision,
                    rule_triggered=audited.rule_triggered,
                    audit_id=audited.audit_id,
                    rows=[],
                    message=audited.reason,
                )
            rows_payload = fetched_rows
            affected = len(fetched_rows)
            msg = f"SQL executed ({affected} row(s) returned)"
        else:
            affected = int(res.rowcount or 0)
            msg = f"SQL executed ({affected} row(s) affected)"

    db.refresh(row)
    return ExecuteApprovalResponse(
        approval=row,
        decision=verdict.decision,
        rule_triggered=verdict.rule_triggered,
        audit_id=verdict.audit_id,
        affected_rows=affected,
        rows=rows_payload,
        sent_email=sent_payload,
        refunded_invoice=refunded_payload,
        message=msg,
    )
