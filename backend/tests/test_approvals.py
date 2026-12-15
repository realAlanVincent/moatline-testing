"""Tests for Human-in-the-Loop (HITL) approval creation, SHA-256 fingerprinting, and one-time replay.
Tests firewall/approvals.py and firewall/engine.py HITL workflows."""

from pathlib import Path

from sqlalchemy.orm import sessionmaker

from app.config import load_policy
from app.db import init_db, make_session_factory
from app.firewall.approvals import compute_fingerprint
from app.firewall.engine import ToolCallInput, evaluate_request
from app.models import ApprovalRequest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _setup_db(tmp_path: Path) -> sessionmaker:
    sf = make_session_factory(f"sqlite:///{tmp_path / 'approvals.db'}")
    init_db(sf, seed_demo_orders=True)
    return sf


def test_hitl_pause_approve_consume_once_and_reject_tamper(tmp_path):
    sf = _setup_db(tmp_path)
    policy = load_policy(REPO_ROOT / "moatline.sandbox.yaml", env={})
    original_args = {"sql": "UPDATE orders SET status = 'shipped' WHERE id = 1"}
    req = ToolCallInput("sql_query", original_args, "mcp", "Update order 1", "fulfillment-bot")

    with sf() as db:
        paused = evaluate_request(db, policy, req)
        assert paused.decision == "REQUIRE_APPROVAL"
        assert paused.rule_triggered == "SQL_NON_SELECT_UPDATE"
        assert paused.approval_id is not None

        row = db.get(ApprovalRequest, paused.approval_id)
        assert row is not None
        assert row.status == "PENDING"
        assert row.request_fingerprint == compute_fingerprint("sql_query", original_args)

        # Cannot replay while still PENDING
        still_pending = evaluate_request(db, policy, ToolCallInput("sql_query", original_args, "mcp", approval_id=paused.approval_id))
        assert still_pending.decision == "BLOCKED"
        assert still_pending.rule_triggered == "HITL_INVALID_APPROVAL"

        # Simulate operator approval
        row.status = "APPROVED"
        db.commit()

        # Tampered arguments with same approval_id must fail fingerprint check
        tampered_args = {"sql": "UPDATE orders SET status = 'cancelled' WHERE id = 1"}
        tampered = evaluate_request(db, policy, ToolCallInput("sql_query", tampered_args, "mcp", approval_id=paused.approval_id))
        assert tampered.decision == "BLOCKED"
        assert tampered.rule_triggered == "HITL_INVALID_APPROVAL"

        # Exact request replays once and transitions APPROVED -> CONSUMED
        replayed = evaluate_request(db, policy, ToolCallInput("sql_query", original_args, "mcp", approval_id=paused.approval_id))
        assert replayed.decision == "ALLOWED"
        assert replayed.rule_triggered == "HITL_GRANT_CONSUMED"

        db.refresh(row)
        assert row.status == "CONSUMED"
        assert row.consumed_at is not None

        # Second replay of the same approval_id is blocked
        second_replay = evaluate_request(db, policy, ToolCallInput("sql_query", original_args, "mcp", approval_id=paused.approval_id))
        assert second_replay.decision == "BLOCKED"
        assert second_replay.rule_triggered == "HITL_INVALID_APPROVAL"
