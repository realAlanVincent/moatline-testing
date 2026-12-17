"""Appends SHA-256 hash-chained audit logs from GENESIS and verifies chain integrity.
Called by firewall/engine.py, routes/audit.py, and routes/approvals.py."""

import hashlib
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS_HASH = "GENESIS"
_PG_CHAIN_LOCK_ID = 0x4D4F4154  # PostgreSQL advisory lock ID ('MOAT')
_thread_lock = threading.Lock()


@dataclass(frozen=True)
class ChainVerification:
    """Result of scanning all audit_logs rows from GENESIS."""

    valid: bool
    broken_id: int | None
    total_logs: int
    tampered_ids: list[int] = field(default_factory=list)


def _utc_iso(ts: datetime) -> str:
    # Normalize naive SQLite datetimes and aware Postgres datetimes to identical UTC ISO strings.
    utc_dt = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    return utc_dt.isoformat()


def compute_row_hash(
    *, prev_hash: str, timestamp: datetime, protocol: str, tool_name: str,
    actor: str | None, user_prompt: str, generated_sql: str, request_payload: str,
    decision: str, rule_triggered: str, latency_ms: float,
    risk_score: int = 0, detection_layer: str = "deterministic",
    risk_breakdown: str = "{}",
) -> str:
    """Compute SHA-256(prev_hash + all audit fields) so any edit invalidates the hash."""
    payload = {
        "prev_hash": prev_hash, "timestamp": _utc_iso(timestamp), "protocol": protocol,
        "tool_name": tool_name, "actor": actor, "user_prompt": user_prompt,
        "generated_sql": generated_sql, "request_payload": request_payload,
        "decision": decision, "rule_triggered": rule_triggered,
        "risk_score": int(risk_score), "detection_layer": detection_layer,
        "risk_breakdown": str(risk_breakdown if risk_breakdown is not None else "{}"),
        "latency_ms": round(float(latency_ms), 4),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session, *, user_prompt: str, generated_sql: str, decision: str,
    rule_triggered: str, protocol: str = "http", tool_name: str = "sql_query",
    actor: str | None = None, request_payload: str = "", latency_ms: float = 0.0,
    risk_score: int = 0, detection_layer: str = "deterministic", risk_breakdown: str = "{}",
) -> AuditLog:
    """Append one hash-chained AuditLog row safely under concurrent requests."""
    rounded_ms = round(float(latency_ms), 4)
    normalized_risk = int(risk_score)
    with _thread_lock:
        for attempt in range(5):
            bind = db.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _PG_CHAIN_LOCK_ID})

            last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
            prev_hash = last.curr_hash if last is not None else GENESIS_HASH
            ts = datetime.now(timezone.utc)
            curr_hash = compute_row_hash(
                prev_hash=prev_hash, timestamp=ts, protocol=protocol, tool_name=tool_name,
                actor=actor, user_prompt=user_prompt, generated_sql=generated_sql,
                request_payload=request_payload, decision=decision,
                rule_triggered=rule_triggered, latency_ms=rounded_ms,
                risk_score=normalized_risk, detection_layer=detection_layer,
                risk_breakdown=risk_breakdown,
            )
            entry = AuditLog(
                timestamp=ts, protocol=protocol, tool_name=tool_name, actor=actor,
                user_prompt=user_prompt, generated_sql=generated_sql,
                request_payload=request_payload, decision=decision,
                rule_triggered=rule_triggered, risk_score=normalized_risk,
                detection_layer=detection_layer, risk_breakdown=risk_breakdown,
                latency_ms=rounded_ms, prev_hash=prev_hash, curr_hash=curr_hash,
            )
            db.add(entry)
            try:
                db.commit()
                db.refresh(entry)
                return entry
            except IntegrityError:
                db.rollback()
                if attempt == 4:
                    raise

    raise RuntimeError("Failed to append audit log after retries")


def verify_chain(db: Session) -> ChainVerification:
    """Recompute every SHA-256 hash from GENESIS and return all corrupted row IDs."""
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    expected_prev = GENESIS_HASH
    tampered_ids: list[int] = []

    for row in rows:
        expected_curr = compute_row_hash(
            prev_hash=row.prev_hash, timestamp=row.timestamp, protocol=row.protocol,
            tool_name=row.tool_name, actor=row.actor, user_prompt=row.user_prompt,
            generated_sql=row.generated_sql, request_payload=row.request_payload,
            decision=row.decision, rule_triggered=row.rule_triggered, latency_ms=row.latency_ms,
            risk_score=row.risk_score, detection_layer=row.detection_layer,
            risk_breakdown=row.risk_breakdown,
        )
        if row.prev_hash != expected_prev or row.curr_hash != expected_curr:
            tampered_ids.append(row.id)
        expected_prev = row.curr_hash

    return ChainVerification(
        valid=len(tampered_ids) == 0,
        broken_id=tampered_ids[0] if tampered_ids else None,
        total_logs=len(rows),
        tampered_ids=tampered_ids,
    )
