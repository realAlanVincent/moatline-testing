"""Gateway control endpoints: /api/status, /api/kill-switch, /api/policy, and /api/stats.
Registered in main.py and consumed by the frontend TopBar and OverviewPage."""

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.auth import configured_api_key, require_api_key
from app.db import get_db
from app.firewall.kill_switch import is_killed, set_killed
from app.models import ApprovalRequest, AuditLog
from app.schemas import KillSwitchRequest, StatsResponse, StatusResponse

router = APIRouter(prefix="/api", tags=["control"])


@router.get("/status", response_model=StatusResponse)
def get_status(request: Request, db: Session = Depends(get_db)) -> StatusResponse:
    """Return gateway status, kill switch flag, sandbox mode, and whether API auth is active."""
    return StatusResponse(
        status="ok",
        killed=is_killed(db),
        sandbox_enabled=request.app.state.policy.sandbox.enabled,
        auth_required=bool(configured_api_key(request)),
    )


@router.post("/kill-switch", response_model=StatusResponse, dependencies=[Depends(require_api_key)])
def toggle_kill_switch(
    payload: KillSwitchRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> StatusResponse:
    """Enable or disable the persistent global kill switch."""
    killed = set_killed(db, payload.killed)
    return StatusResponse(
        status="ok",
        killed=killed,
        sandbox_enabled=request.app.state.policy.sandbox.enabled,
        auth_required=bool(configured_api_key(request)),
    )


@router.get("/policy")
def get_policy(request: Request) -> dict[str, Any]:
    """Return active policy configuration with sensitive credentials redacted."""
    return request.app.state.policy.model_dump(
        mode="json",
        exclude={"sandbox": {"groq_api_key", "database_url"}},
    )


@router.get("/stats", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)) -> StatsResponse:
    """Return aggregate counts across audit_logs and pending approval_requests."""
    row = db.execute(
        select(
            func.count(AuditLog.id).label("total"),
            func.coalesce(func.sum(case((AuditLog.decision == "ALLOWED", 1), else_=0)), 0).label("allowed"),
            func.coalesce(func.sum(case((AuditLog.decision == "BLOCKED", 1), else_=0)), 0).label("blocked"),
            func.coalesce(func.sum(case((AuditLog.decision == "APPROVED", 1), else_=0)), 0).label("approved"),
            func.coalesce(func.sum(case((AuditLog.decision == "REQUIRE_APPROVAL", 1), else_=0)), 0).label("require_approval"),
            func.coalesce(func.avg(AuditLog.latency_ms), 0.0).label("avg_latency"),
        )
    ).one()

    total = int(row.total or 0)
    blocked = int(row.blocked or 0)
    pending = int(
        db.scalar(select(func.count(ApprovalRequest.id)).where(ApprovalRequest.status == "PENDING")) or 0
    )
    return StatsResponse(
        total_logs=total,
        allowed=int(row.allowed or 0),
        blocked=blocked,
        approved=int(row.approved or 0),
        require_approval=int(row.require_approval or 0),
        pending_approvals=pending,
        block_rate=round((blocked / total) * 100.0, 2) if total else 0.0,
        avg_latency_ms=round(float(row.avg_latency or 0.0), 4),
    )
