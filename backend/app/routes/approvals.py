"""Human-in-the-Loop (HITL) approval queue listing and Approve/Deny decision routes.
Registered in main.py and consumed by the frontend ApprovalsPage."""

from datetime import datetime, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.db import get_db
from app.firewall.audit import append_audit_log
from app.models import ApprovalRequest
from app.schemas import ApprovalDecisionRequest, ApprovalEntry

router = APIRouter(prefix="/api", tags=["approvals"])
_VALID_STATUSES = frozenset({"PENDING", "APPROVED", "DENIED", "CONSUMED"})


def _decide(
    approval_id: int,
    *,
    status: str,
    decision: str,
    rule: str,
    payload: ApprovalDecisionRequest | None,
    db: Session,
) -> ApprovalRequest:
    row = db.get(ApprovalRequest, approval_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Approval request #{approval_id} not found")
    if row.status != "PENDING":
        raise HTTPException(status_code=409, detail=f"Approval #{approval_id} is already {row.status}")

    row.status = status
    row.reviewer_note = (payload.note.strip() or None) if payload and payload.note else None
    row.decided_at = datetime.now(timezone.utc)

    append_audit_log(
        db,
        user_prompt=row.user_prompt,
        generated_sql=row.generated_sql,
        decision=decision,
        rule_triggered=rule,
        protocol=row.protocol,
        tool_name=row.tool_name,
        actor=row.actor,
        request_payload=row.request_payload,
        risk_score=row.risk_score,
        detection_layer="hitl_review",
        risk_breakdown=row.risk_breakdown or "{}",
    )
    db.refresh(row)
    return row


@router.get("/approvals", response_model=list[ApprovalEntry])
def list_approvals(status: str | None = Query(default=None), db: Session = Depends(get_db)) -> list[ApprovalRequest]:
    """List HITL approval requests newest-first, optionally filtered by status."""
    stmt = select(ApprovalRequest)
    if status is not None:
        norm = status.strip().upper()
        if norm not in _VALID_STATUSES:
            raise HTTPException(status_code=422, detail=f"Invalid status '{status}'")
        stmt = stmt.where(ApprovalRequest.status == norm)
    return list(db.scalars(stmt.order_by(ApprovalRequest.id.desc())).all())


@router.post("/approvals/{approval_id}/approve", response_model=ApprovalEntry, dependencies=[Depends(require_api_key)])
def approve_request(
    approval_id: int,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> ApprovalRequest:
    """Approve a PENDING request so it can replay once."""
    return _decide(approval_id, status="APPROVED", decision="APPROVED", rule="HITL_APPROVED", payload=payload, db=db)


@router.post("/approvals/{approval_id}/deny", response_model=ApprovalEntry, dependencies=[Depends(require_api_key)])
def deny_request(
    approval_id: int,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
) -> ApprovalRequest:
    """Deny a PENDING request and log the rejection to the audit chain."""
    return _decide(approval_id, status="DENIED", decision="BLOCKED", rule="HITL_DENIED", payload=payload, db=db)
