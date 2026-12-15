"""Audit log query (/api/logs) and SHA-256 chain integrity check (/api/audit/verify).
Registered in main.py and consumed by the frontend TopBar and AuditLogPage."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.db import get_db
from app.firewall.audit import verify_chain
from app.models import AuditLog
from app.schemas import AuditLogEntry, AuditVerifyResponse

router = APIRouter(prefix="/api", tags=["audit"])


@router.get("/logs", response_model=list[AuditLogEntry])
def list_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    decision: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    q: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[AuditLog]:
    """Return audit logs ordered newest-first with optional search and filters."""
    stmt = select(AuditLog)
    if decision and decision.strip():
        stmt = stmt.where(AuditLog.decision == decision.strip().upper())
    if protocol and protocol.strip():
        stmt = stmt.where(AuditLog.protocol == protocol.strip().lower())
    if q and q.strip():
        escaped = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        stmt = stmt.where(
            or_(
                AuditLog.user_prompt.ilike(pattern, escape="\\"),
                AuditLog.generated_sql.ilike(pattern, escape="\\"),
                AuditLog.rule_triggered.ilike(pattern, escape="\\"),
                AuditLog.tool_name.ilike(pattern, escape="\\"),
            )
        )
    stmt = stmt.order_by(AuditLog.id.desc()).offset(offset).limit(limit)
    return list(db.scalars(stmt).all())


@router.get("/audit/verify", response_model=AuditVerifyResponse)
def verify_audit_chain(db: Session = Depends(get_db)) -> AuditVerifyResponse:
    """Verify every SHA-256 link in audit_logs starting from GENESIS."""
    result = verify_chain(db)
    return AuditVerifyResponse(
        valid=result.valid,
        broken_id=result.broken_id,
        tampered_ids=result.tampered_ids,
        total_logs=result.total_logs,
    )
