"""Sliding-window actor behavioral anomaly detector backed by AuditLog."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models import AuditLog


@dataclass(frozen=True)
class AnomalyResult:
    """Behavioral risk assessment for an actor over a recent time window."""

    actor: str
    recent_requests: int
    recent_blocks: int
    risk_score: float
    level: str
    reason: str


def _risk_level(score: float) -> str:
    """Map a bounded risk score in [0.0, 1.0] to a discrete severity level."""
    if score >= 0.70:
        return "high"
    if score >= 0.35:
        return "medium"
    return "low"


def evaluate_actor_anomaly(
    db: Session,
    actor: str | None,
    *,
    window_seconds: int = 300,
) -> AnomalyResult:
    """Evaluate recent blocked probes and request burst rate for an actor."""
    if not actor or not actor.strip():
        return AnomalyResult(
            actor="",
            recent_requests=0,
            recent_blocks=0,
            risk_score=0.0,
            level="low",
            reason="No actor provided.",
        )

    clean_actor = actor.strip()
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    bind = db.get_bind()
    query_cutoff = cutoff.replace(tzinfo=None) if (bind is not None and bind.dialect.name == "sqlite") else cutoff

    row = db.execute(
        select(
            func.count(AuditLog.id).label("recent_requests"),
            func.coalesce(func.sum(case((AuditLog.decision == "BLOCKED", 1), else_=0)), 0).label("recent_blocks"),
        ).where(
            AuditLog.actor == clean_actor,
            AuditLog.timestamp >= query_cutoff,
        )
    ).one()

    recent_requests = int(row.recent_requests or 0)
    recent_blocks = int(row.recent_blocks or 0)

    reasons: list[str] = []
    score = 0.0

    # Signal 1: Blocked-probe strikes (catches repeated firewall probing).
    if recent_blocks >= 3:
        score += 0.90
        reasons.append(f"{recent_blocks} blocked probes in last {window_seconds}s")
    elif recent_blocks == 2:
        score += 0.55
        reasons.append(f"2 blocked probes in last {window_seconds}s")
    elif recent_blocks == 1:
        score += 0.25
        reasons.append(f"1 blocked probe in last {window_seconds}s")

    # Signal 2: Request burst rate.
    if recent_requests > 25:
        score += 0.45
        reasons.append(f"high burst rate ({recent_requests} requests in {window_seconds}s)")
    elif recent_requests > 10:
        score += 0.20
        reasons.append(f"elevated burst rate ({recent_requests} requests in {window_seconds}s)")

    bounded_score = round(min(1.0, score), 4)
    level = _risk_level(bounded_score)
    reason = "; ".join(reasons) if reasons else "Normal actor behavior."

    return AnomalyResult(
        actor=clean_actor,
        recent_requests=recent_requests,
        recent_blocks=recent_blocks,
        risk_score=bounded_score,
        level=level,
        reason=reason,
    )
