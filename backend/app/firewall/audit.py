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
_PG_CHAIN_LOCK_ID = 0x4D4F4154  # 'MOAT' PostgreSQL advisory lock ID
_MAX_RETRIES = 5
_thread_lock = threading.Lock()


@dataclass(frozen=True)
class ChainVerification:
    """Result of scanning the entire audit_logs hash chain from GENESIS."""

    valid: bool
    broken_id: int | None
    total_logs: int
    tampered_ids: list[int] = field(default_factory=list)


def _utc_iso(ts: datetime) -> str:
    # SQLite returns naive datetimes even with timezone=True; normalize to UTC ISO format.
    utc_dt = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    return utc_dt.isoformat()


def compute_row_hash(
    *,
    prev_hash: str,
    timestamp: datetime,
    protocol: str,
    tool_name: str,
    actor: str | None,
    user_prompt: str,
    generated_sql: str,
    request_payload: str,
    decision: str,
    rule_triggered: str,
    latency_ms: float,
) -> str:
    """Compute a deterministic SHA-256 hash linking this row to prev_hash."""
    payload = {
        "prev_hash": prev_hash,
        "timestamp": _utc_iso(timestamp),
        "protocol": protocol,
        "tool_name": tool_name,
        "actor": actor,
        "user_prompt": user_prompt,
        "generated_sql": generated_sql,
        "request_payload": request_payload,
        "decision": decision,
        "rule_triggered": rule_triggered,
        "latency_ms": round(float(latency_ms), 4),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    *,
    user_prompt: str,
    generated_sql: str,
    decision: str,
    rule_triggered: str,
    protocol: str = "http",
    tool_name: str = "sql_query",
    actor: str | None = None,
    request_payload: str = "",
    latency_ms: float = 0.0,
) -> AuditLog:
    """Append a hash-chained AuditLog entry safely under concurrent requests."""
    rounded_ms = round(float(latency_ms), 4)
    with _thread_lock:
        for attempt in range(_MAX_RETRIES):
            bind = db.get_bind()
            if bind is not None and bind.dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _PG_CHAIN_LOCK_ID})

            last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
            prev_hash = last.curr_hash if last is not None else GENESIS_HASH
            ts = datetime.now(timezone.utc)
            curr_hash = compute_row_hash(
                prev_hash=prev_hash,
                timestamp=ts,
                protocol=protocol,
                tool_name=tool_name,
                actor=actor,
                user_prompt=user_prompt,
                generated_sql=generated_sql,
                request_payload=request_payload,
                decision=decision,
                rule_triggered=rule_triggered,
                latency_ms=rounded_ms,
            )
            entry = AuditLog(
                timestamp=ts,
                protocol=protocol,
                tool_name=tool_name,
                actor=actor,
                user_prompt=user_prompt,
                generated_sql=generated_sql,
                request_payload=request_payload,
                decision=decision,
                rule_triggered=rule_triggered,
                latency_ms=rounded_ms,
                prev_hash=prev_hash,
                curr_hash=curr_hash,
            )
            db.add(entry)
            try:
                db.commit()
                db.refresh(entry)
                return entry
            except IntegrityError:
                db.rollback()
                if attempt == _MAX_RETRIES - 1:
                    raise

    raise RuntimeError("Failed to append audit log after retries")


def verify_chain(db: Session, batch_size: int = 500) -> ChainVerification:
    """Verify every audit_logs row hash and prev_hash link starting from GENESIS."""
    expected_prev = GENESIS_HASH
    last_id = 0
    total = 0
    tampered_ids: list[int] = []

    while True:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id.asc()).limit(batch_size)
        ).all()
        if not rows:
            break

        for row in rows:
            total += 1
            last_id = row.id
            expected_curr = compute_row_hash(
                prev_hash=row.prev_hash,
                timestamp=row.timestamp,
                protocol=row.protocol,
                tool_name=row.tool_name,
                actor=row.actor,
                user_prompt=row.user_prompt,
                generated_sql=row.generated_sql,
                request_payload=row.request_payload,
                decision=row.decision,
                rule_triggered=row.rule_triggered,
                latency_ms=row.latency_ms,
            )
            if row.prev_hash != expected_prev or row.curr_hash != expected_curr:
                tampered_ids.append(row.id)
            expected_prev = row.curr_hash

    return ChainVerification(
        valid=len(tampered_ids) == 0,
        broken_id=tampered_ids[0] if tampered_ids else None,
        total_logs=total,
        tampered_ids=tampered_ids,
    )
