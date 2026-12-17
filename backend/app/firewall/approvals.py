"""Manages Human-in-the-Loop (HITL) approvals with SHA-256 request fingerprinting.
Called by firewall/engine.py to pause risky calls and atomically consume APPROVED grants once."""

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.models import ApprovalRequest


def extract_sql(arguments: dict[str, Any] | None) -> str:
    """Extract a SQL string from common tool-call argument keys."""
    if not arguments:
        return ""
    for key in ("sql", "query", "statement"):
        value = arguments.get(key)
        if isinstance(value, str):
            return value
    return ""


def compute_fingerprint(tool_name: str, arguments: dict[str, Any] | None) -> str:
    """Compute a deterministic SHA-256 fingerprint over {tool_name, arguments}."""
    canonical = json.dumps(
        {"tool_name": (tool_name or "").strip(), "arguments": arguments or {}},
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_pending_approval(
    db: Session,
    *,
    protocol: str,
    tool_name: str,
    actor: str | None,
    input_text: str | None,
    arguments: dict[str, Any],
    rule_triggered: str,
    reason: str,
    risk_score: int = 0,
    risk_breakdown: str = "{}",
) -> ApprovalRequest:
    """Persist a PENDING approval row bound to the canonical SHA-256 request fingerprint."""
    approval = ApprovalRequest(
        status="PENDING",
        protocol=protocol,
        tool_name=tool_name,
        actor=actor,
        user_prompt=input_text or "",
        generated_sql=extract_sql(arguments),
        request_payload=json.dumps(arguments, sort_keys=True, default=str),
        request_fingerprint=compute_fingerprint(tool_name, arguments),
        rule_triggered=rule_triggered,
        reason=reason or f"Paused pending human approval ({rule_triggered})",
        risk_score=int(risk_score),
        risk_breakdown=risk_breakdown,
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)
    return approval


def consume_approved_request(
    db: Session,
    *,
    approval_id: int,
    tool_name: str,
    arguments: dict[str, Any],
) -> tuple[bool, str]:
    """Atomically transition an APPROVED request to CONSUMED if its SHA-256 fingerprint matches."""
    expected_fp = compute_fingerprint(tool_name, arguments)
    now = datetime.now(timezone.utc)

    result = db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.status == "APPROVED",
            ApprovalRequest.request_fingerprint == expected_fp,
        )
        .values(status="CONSUMED", consumed_at=now)
    )
    db.commit()
    db.expire_all()

    if result.rowcount == 1:
        return True, f"Consumed single-use HITL approval #{approval_id}"

    existing = db.get(ApprovalRequest, approval_id)
    if existing is None:
        return False, f"Approval request #{approval_id} not found"
    if existing.status != "APPROVED":
        return False, f"Approval #{approval_id} is {existing.status} (expected APPROVED)"
    if not hmac.compare_digest(existing.request_fingerprint or "", expected_fp):
        return False, f"Request fingerprint mismatch for approval #{approval_id}"
    return False, f"Approval #{approval_id} could not be consumed"
