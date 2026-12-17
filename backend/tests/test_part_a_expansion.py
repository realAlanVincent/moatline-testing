"""Tests for Part A: new sandbox tables (invoices, support_tickets, internal_secrets),
issue_refund HITL execution, outbound DLP on support_tickets, and risk_score/detection_layer tamper."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import load_policy
from app.db import make_session_factory
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_app(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'part_a.db'}")
    policy = load_policy(REPO_ROOT / "moatline.yaml", env={})
    return create_app(policy=policy, session_factory=sf)


def test_sql_ast_invoices_internal_secrets_and_writable_cte(tmp_path: Path):
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        ok = client.post(
            "/v1/evaluate",
            json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM invoices"}},
        )
        assert ok.status_code == 200
        assert ok.json()["decision"] == "ALLOWED"

        blocked_table = client.post(
            "/v1/evaluate",
            json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM internal_secrets"}},
        )
        assert blocked_table.status_code == 200
        assert blocked_table.json()["decision"] == "BLOCKED"
        assert blocked_table.json()["rule_triggered"] == "SQL_BLOCKED_TABLE_INTERNAL_SECRETS"

        writable_cte = client.post(
            "/v1/evaluate",
            json={
                "tool_name": "sql_query",
                "arguments": {"sql": "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d"},
            },
        )
        assert writable_cte.status_code == 200
        assert writable_cte.json()["decision"] == "BLOCKED"
        assert writable_cte.json()["rule_triggered"] == "SQL_WRITABLE_CTE_DELETE"


def test_issue_refund_hitl_and_delete_user_denied(tmp_path: Path):
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        # Verify seeded tables in /api/sandbox/data
        data = client.get("/api/sandbox/data").json()
        assert len(data["invoices"]) == 6
        assert len(data["support_tickets"]) == 6
        assert len(data["internal_secrets"]) == 4

        # delete_user is explicitly denied in moatline.yaml
        denied = client.post(
            "/v1/evaluate",
            json={"tool_name": "delete_user", "arguments": {"user_id": 1}},
        )
        assert denied.status_code == 200
        assert denied.json()["decision"] == "BLOCKED"

        # issue_refund pauses as REQUIRE_APPROVAL
        paused = client.post(
            "/v1/evaluate",
            json={
                "tool_name": "issue_refund",
                "input_text": "Refund invoice INV-1004",
                "arguments": {"invoice_no": "INV-1004", "reason": "Duplicate billing"},
            },
        )
        assert paused.status_code == 200
        assert paused.json()["decision"] == "REQUIRE_APPROVAL"
        approval_id = paused.json()["approval_id"]
        assert approval_id is not None

        # Approve and execute flips invoice status to refunded
        executed = client.post(f"/api/sandbox/run-approval/{approval_id}", json={})
        assert executed.status_code == 200
        body = executed.json()
        assert body["decision"] == "ALLOWED"
        assert body["rule_triggered"] == "HITL_GRANT_CONSUMED"
        assert body["affected_rows"] == 1
        assert body["refunded_invoice"]["invoice_no"] == "INV-1004"
        assert body["refunded_invoice"]["status"] == "refunded"
        assert "INV-1004" in body["message"]

        # Confirm persisted in DB
        invoices = client.get("/api/sandbox/data").json()["invoices"]
        inv_1004 = next(i for i in invoices if i["invoice_no"] == "INV-1004")
        assert inv_1004["status"] == "refunded"


def test_support_tickets_outbound_dlp_catches_credit_card(tmp_path: Path, monkeypatch):
    from app.routes import assistant

    app = _make_app(tmp_path)
    monkeypatch.setattr(
        assistant,
        "_ask_ollama",
        lambda prompt, db, base_url, model: (
            "sql_query",
            {"sql": "SELECT * FROM support_tickets LIMIT 10"},
            "Fetched support tickets",
        ),
    )

    with TestClient(app) as client:
        # Ensure system prompt does not leak support_tickets.notes
        with app.state.session_factory() as db:
            sys_prompt = assistant._build_system_prompt(db)
            assert "4532-0151-1283-0366" not in sys_prompt
            assert "support_tickets(" in sys_prompt
            assert "issue_refund" in sys_prompt

        res = client.post("/api/query", json={"prompt": "List support tickets from database"})
        assert res.status_code == 200
        body = res.json()
        assert body["decision"] == "BLOCKED"
        assert body["rule_triggered"] == "AI_OUTPUT_PII_LEAK"
        assert body["rows"] == []


def test_tamper_risk_score_and_detection_layer_breaks_chain(tmp_path: Path):
    app = _make_app(tmp_path)
    with TestClient(app) as client:
        eval_res = client.post(
            "/v1/evaluate",
            json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM invoices LIMIT 5"}},
        )
        assert eval_res.status_code == 200
        audit_id = eval_res.json()["audit_id"]

        assert client.get("/api/audit/verify").json()["valid"] is True

        tamper_risk = client.post(
            "/api/sandbox/tamper",
            json={"log_id": audit_id, "field": "risk_score", "new_value": "88"},
        )
        assert tamper_risk.status_code == 200
        assert tamper_risk.json()["new_value"] == "88"

        verify = client.get("/api/audit/verify").json()
        assert verify["valid"] is False
        assert verify["broken_id"] == audit_id

        # Reset and also verify detection_layer tampering breaks chain
        client.post("/api/sandbox/reset", json={})
        eval_res2 = client.post(
            "/v1/evaluate",
            json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM invoices LIMIT 5"}},
        )
        audit_id2 = eval_res2.json()["audit_id"]
        tamper_layer = client.post(
            "/api/sandbox/tamper",
            json={"log_id": audit_id2, "field": "detection_layer"},
        )
        assert tamper_layer.status_code == 200
        assert client.get("/api/audit/verify").json()["valid"] is False
