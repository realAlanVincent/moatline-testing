"""Firewall evaluation endpoints: POST /v1/evaluate and POST /v1/scan-output.
Protected by optional X-API-Key auth and delegates checks to firewall/engine.py."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.db import get_db
from app.firewall.engine import GuardVerdict, ToolCallInput, evaluate_request, scan_outbound_output
from app.schemas import EvaluateRequest, GuardVerdictResponse, ScanFindingResponse, ScanOutputRequest

router = APIRouter(prefix="/v1", tags=["evaluate"], dependencies=[Depends(require_api_key)])


def _to_response(verdict: GuardVerdict) -> GuardVerdictResponse:
    return GuardVerdictResponse(
        decision=verdict.decision,
        rule_triggered=verdict.rule_triggered,
        reason=verdict.reason,
        sanitized_arguments=verdict.sanitized_arguments,
        findings=[
            ScanFindingResponse(
                scanner=f.scanner,
                rule_id=f.rule_id,
                severity=f.severity,
                message=f.message,
                field=f.field,
            )
            for f in verdict.findings
        ],
        audit_id=verdict.audit_id,
        curr_hash=verdict.curr_hash,
        approval_id=verdict.approval_id,
        latency_ms=verdict.latency_ms,
        risk_score=verdict.risk_score,
        detection_layer=verdict.detection_layer,
        risk_breakdown=verdict.risk_breakdown,
    )


@router.post("/evaluate", response_model=GuardVerdictResponse)
def evaluate_tool_call(
    payload: EvaluateRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> GuardVerdictResponse:
    """Evaluate a tool call through the 5-step security firewall pipeline."""
    call = ToolCallInput(
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        protocol=payload.protocol,
        input_text=payload.input_text,
        actor=payload.actor,
        approval_id=payload.approval_id,
    )
    verdict = evaluate_request(db, request.app.state.policy, call)
    return _to_response(verdict)


@router.post("/scan-output", response_model=GuardVerdictResponse)
def scan_output(
    payload: ScanOutputRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> GuardVerdictResponse:
    """Scan outbound tool output text for leaked secrets or PII."""
    call = ToolCallInput(
        tool_name=payload.tool_name,
        arguments={},
        protocol=payload.protocol,
        actor=payload.actor,
    )
    verdict = scan_outbound_output(db, request.app.state.policy, payload.output_text, req=call)
    return _to_response(verdict)
