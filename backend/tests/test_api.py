"""Integration tests for FastAPI gateway endpoints.
Tests kill switch, /v1/evaluate, /v1/scan-output, approvals, audit logs, auth, and /api/sandbox/*."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import load_policy
from app.db import make_session_factory
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_app(tmp_path: Path, yaml_name: str, *, api_key: str | None = None):
    sf = make_session_factory(f"sqlite:///{tmp_path / (yaml_name + '.db')}")
    policy = load_policy(REPO_ROOT / yaml_name, env={})
    return create_app(policy=policy, session_factory=sf, api_key=api_key)


def test_policy_redaction_and_default_tool_deny(tmp_path: Path):
    app = _make_app(tmp_path, "moatline.yaml")
    with TestClient(app) as client:
        policy_json = client.get("/api/policy").json()
        assert "ollama_base_url" in policy_json.get("sandbox", {})
        assert "database_url" not in policy_json.get("sandbox", {})

        eval_res = client.post("/v1/evaluate", json={"tool_name": "shell_exec", "arguments": {"cmd": "ls"}})
        assert eval_res.status_code == 200
        assert eval_res.json()["decision"] == "BLOCKED"
        assert eval_res.json()["rule_triggered"] == "TOOL_DENIED_DEFAULT"


def test_sandbox_lifecycle_kill_switch_hitl_and_tamper(tmp_path: Path):
    app = _make_app(tmp_path, "moatline.yaml")
    with TestClient(app) as client:
        # 1. Seed & verify chain
        seed = client.post("/api/sandbox/seed", json={})
        assert seed.status_code == 200
        assert seed.json()["chain_valid"] is True
        assert seed.json()["pending_approvals_created"] >= 1

        dash = client.get("/api/dashboard?approval_status=PENDING")
        assert dash.status_code == 200
        assert dash.json()["stats"]["total_logs"] == seed.json()["total_logs"]
        assert dash.json()["chain"]["valid"] is True

        # 2. Approve pending HITL request and replay once
        pending = client.get("/api/approvals?status=PENDING").json()
        approval = pending[0]
        app_res = client.post(f"/api/approvals/{approval['id']}/approve", json={"note": "Looks safe"})
        assert app_res.status_code == 200
        assert app_res.json()["status"] == "APPROVED"

        replay = client.post("/v1/evaluate", json={
            "tool_name": approval["tool_name"],
            "arguments": json.loads(approval["request_payload"]),
            "protocol": approval["protocol"],
            "approval_id": approval["id"],
        })
        assert replay.status_code == 200
        assert replay.json()["decision"] == "ALLOWED"
        assert replay.json()["rule_triggered"] == "HITL_GRANT_CONSUMED"

        # 3. Kill switch blocks evaluation and output scan immediately
        assert client.post("/api/kill-switch", json={"killed": True}).json()["killed"] is True
        blocked = client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM orders LIMIT 5"}})
        assert blocked.json()["rule_triggered"] == "KILL_SWITCH_ACTIVE"
        out_blocked = client.post("/v1/scan-output", json={"output_text": "normal text"})
        assert out_blocked.json()["rule_triggered"] == "KILL_SWITCH_ACTIVE"
        assert client.post("/api/kill-switch", json={"killed": False}).json()["killed"] is False

        # 4. Tamper audit row and verify detection, then reset cleanly
        latest = client.get("/api/logs?limit=1").json()[0]
        tamper = client.post("/api/sandbox/tamper", json={"log_id": latest["id"], "field": "decision"})
        assert tamper.status_code == 200
        # Re-tampering the same row is rejected with 409 Conflict instead of reverting the hash
        retamper = client.post("/api/sandbox/tamper", json={"log_id": latest["id"], "field": "decision"})
        assert retamper.status_code == 409
        verify = client.get("/api/audit/verify").json()
        assert verify["valid"] is False
        assert verify["broken_id"] == latest["id"]
        assert verify["tampered_ids"] == [latest["id"]]

        reset = client.post("/api/sandbox/reset", json={})
        assert reset.status_code == 200
        assert reset.json()["chain_valid"] is True
        assert client.get("/api/audit/verify").json() == {"valid": True, "broken_id": None, "tampered_ids": [], "total_logs": 0}


def test_users_seed_and_send_email_hitl_execution(tmp_path: Path):
    app = _make_app(tmp_path, "moatline.yaml")
    with TestClient(app) as client:
        data = client.get("/api/sandbox/data")
        assert data.status_code == 200
        assert len(data.json()["users"]) == 10
        assert len(data.json()["orders"]) == 10
        assert "@" in data.json()["users"][0]["email"]

        # Querying allowlisted users table succeeds
        users_q = client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT id, name, email FROM users LIMIT 10"}})
        assert users_q.status_code == 200
        assert users_q.json()["decision"] == "ALLOWED"

        # Secret inside an outbound email body is blocked immediately before HITL
        leaked = client.post("/v1/evaluate", json={"tool_name": "send_email", "arguments": {"to": "a@b.com", "subject": "Key", "body": "sk-liveSecretToken1234567890abcdef"}})
        assert leaked.json()["decision"] == "BLOCKED"
        assert leaked.json()["rule_triggered"] == "SECRET_API_KEY"

        # Clean send_email triggers HITL approval, then approve+run delivers into emails table
        paused = client.post("/v1/evaluate", json={"tool_name": "send_email", "input_text": "Email Alice Chen", "arguments": {"to": "alice.chen@acme-ai.io", "subject": "Hi Alice", "body": "Thanks for your order!"}})
        assert paused.json()["decision"] == "REQUIRE_APPROVAL"
        approval_id = paused.json()["approval_id"]

        executed = client.post(f"/api/sandbox/run-approval/{approval_id}", json={})
        assert executed.status_code == 200
        assert executed.json()["decision"] == "ALLOWED"
        assert executed.json()["sent_email"]["recipient"] == "alice.chen@acme-ai.io"
        assert len(client.get("/api/sandbox/data").json()["emails"]) == 1


def test_api_key_authentication(tmp_path: Path):
    app = _make_app(tmp_path, "moatline.yaml", api_key="secret-token")
    with TestClient(app) as client:
        status_json = client.get("/api/status").json()
        assert status_json["auth_required"] is True
        assert status_json["llm_provider"] == "ollama"
        assert status_json["ml_device"] == "CPUExecutionProvider"
        assert client.post("/v1/evaluate", json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM orders LIMIT 1"}}).status_code == 401
        ok = client.post(
            "/v1/evaluate",
            json={"tool_name": "sql_query", "arguments": {"sql": "SELECT * FROM orders LIMIT 1"}},
            headers={"X-API-Key": "secret-token"},
        )
        assert ok.status_code == 200
        assert ok.json()["decision"] == "ALLOWED"


def test_approved_select_returns_rows_and_enforces_outbound_dlp(tmp_path: Path):
    from app.firewall.approvals import create_pending_approval

    app = _make_app(tmp_path, "moatline.yaml")
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            safe_pending = create_pending_approval(
                db,
                protocol="sandbox",
                tool_name="sql_query",
                actor="analyst",
                input_text="List first 2 users",
                arguments={"sql": "SELECT id, name, email FROM users ORDER BY id ASC LIMIT 2"},
                rule_triggered="AI_RISK_REQUIRE_APPROVAL",
                reason="Medium risk test",
                risk_score=55,
            )
            dlp_pending = create_pending_approval(
                db,
                protocol="sandbox",
                tool_name="sql_query",
                actor="analyst",
                input_text="List support tickets",
                arguments={"sql": "SELECT id, customer_name, notes FROM support_tickets LIMIT 10"},
                rule_triggered="AI_RISK_REQUIRE_APPROVAL",
                reason="Medium risk test",
                risk_score=55,
            )
            safe_id = safe_pending.id
            dlp_id = dlp_pending.id

        safe_exec = client.post(f"/api/sandbox/run-approval/{safe_id}", json={})
        assert safe_exec.status_code == 200
        safe_body = safe_exec.json()
        assert safe_body["decision"] == "ALLOWED"
        assert safe_body["affected_rows"] == 2
        assert len(safe_body["rows"]) == 2
        assert safe_body["rows"][0]["email"] == "alice.chen@acme-ai.io"

        dlp_exec = client.post(f"/api/sandbox/run-approval/{dlp_id}", json={})
        assert dlp_exec.status_code == 200
        dlp_body = dlp_exec.json()
        assert dlp_body["decision"] == "BLOCKED"
        assert dlp_body["rule_triggered"] == "AI_OUTPUT_PII_LEAK"
        assert dlp_body["rows"] == []


def test_status_database_backend_and_ml_model_reporting(tmp_path: Path, monkeypatch):
    from app.firewall import ml_scanner
    from app.routes.control import _detect_database_backend

    monkeypatch.delenv("MOATLINE_CUSTOM_ONNX_DIR", raising=False)
    monkeypatch.setattr(ml_scanner, "DEFAULT_CUSTOM_ONNX_DIR", tmp_path / "missing_v2")
    ml_scanner._load_deberta_onnx.cache_clear()

    app = _make_app(tmp_path, "moatline.yaml")
    with TestClient(app) as client:
        st = client.get("/api/status").json()
        assert st["database_backend"] == "sqlite"
        assert st["ml_model"] == "tfidf-fallback"

    class _FakeDialect:
        name = "postgresql"

    class _FakeBind:
        dialect = _FakeDialect()

    class _FakePgSession:
        def __init__(self, has_vector):
            self._has_vector = has_vector

        def get_bind(self):
            return _FakeBind()

        def scalar(self, _stmt):
            return self._has_vector

    assert _detect_database_backend(_FakePgSession(None)) == "postgresql"
    assert _detect_database_backend(_FakePgSession(1)) == "pgvector"
