from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.config import load_policy
from app.db import make_session_factory
from app.firewall.ml_scanner import scan_prompt_ml
from app.main import create_app
from app.models import ApprovalRequest, AuditLog
from app.ollama_client import chat_with_ollama

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _make_app(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'review_fixes.db'}")
    policy = load_policy(REPO_ROOT / "moatline.yaml", env={})
    return create_app(policy=policy, session_factory=sf), sf


def test_query_runs_ml_once_and_catches_drafted_email_pii(tmp_path: Path) -> None:
    app, _ = _make_app(tmp_path)
    with TestClient(app) as client:
        # 1. Safe SELECT query: scan_prompt_ml called at most once
        with patch("app.routes.assistant._ask_ollama", return_value=("sql_query", {"sql": "SELECT 1 AS ok"}, "ok")):
            with patch("app.firewall.engine.scan_prompt_ml", wraps=scan_prompt_ml) as ml_spy:
                resp = client.post("/api/query", json={"prompt": "Show me a test row"})
                assert resp.status_code == 200
                assert ml_spy.call_count <= 1

        # 2. Drafted send_email containing a credit card: scan_prompt_ml still called at most once,
        #    and Presidio PII NER catches the credit card in the drafted email body.
        draft_args = {
            "to": "alice@example.com",
            "subject": "Card details",
            "body": "Please charge card 4532-1234-5678-9010 for the invoice.",
        }
        with patch("app.routes.assistant._ask_ollama", return_value=("send_email", draft_args, "Drafted email")):
            with patch("app.firewall.engine.scan_prompt_ml", wraps=scan_prompt_ml) as ml_spy:
                resp = client.post("/api/query", json={"prompt": "Email Alice the invoice details"})
                assert resp.status_code == 200
                data = resp.json()
                assert ml_spy.call_count <= 1
                assert data["decision"] in ("BLOCKED", "REQUIRE_APPROVAL")
                assert data["risk_score"] > 0


def test_hitl_decision_propagates_risk_context_to_audit_log(tmp_path: Path) -> None:
    app, sf = _make_app(tmp_path)
    with TestClient(app) as client:
        resp = client.post(
            "/v1/evaluate",
            json={
                "protocol": "mcp",
                "tool_name": "send_email",
                "arguments": {"to": "alice@example.com", "subject": "Status", "body": "All good."},
                "input_text": "Monthly status update for Alice",
                "actor": "test-actor",
            },
        )
        assert resp.status_code == 200
        guard_data = resp.json()
        assert guard_data["decision"] == "REQUIRE_APPROVAL"
        approval_id = guard_data["approval_id"]
        assert approval_id is not None

        with sf() as db:
            approval = db.get(ApprovalRequest, approval_id)
            assert approval is not None
            expected_risk = approval.risk_score

        deny_resp = client.post(f"/api/approvals/{approval_id}/deny", json={"note": "Not allowed"})
        assert deny_resp.status_code == 200

        with sf() as db:
            latest_audit = (
                db.query(AuditLog)
                .filter(AuditLog.rule_triggered == "HITL_DENIED")
                .order_by(AuditLog.id.desc())
                .first()
            )
            assert latest_audit is not None
            assert latest_audit.detection_layer == "hitl_review"
            assert latest_audit.risk_score == expected_risk


def test_ollama_chat_uses_think_false_and_wsl2_gateway_fallback(monkeypatch) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeResp:
        def __init__(self, status_code: int, body: dict):
            self.status_code = status_code
            self._body = body
            self.text = ""

        def json(self):
            return self._body

    def _fake_post(url: str, *, json: dict, timeout: float):
        calls.append((url, json))
        if url.startswith("http://localhost:11434"):
            raise httpx.ConnectError("connection refused")
        return _FakeResp(
            200,
            {
                "message": {
                    "content": '<think>internal</think>{"tool_name":"sql_query","arguments":{"sql":"SELECT 1"},"assistant_message":"ok"}'
                }
            },
        )

    monkeypatch.setattr("app.ollama_client.detect_wsl2_host_ip", lambda: "172.25.0.1")
    monkeypatch.setattr("app.ollama_client.httpx.post", _fake_post)

    content, active_url = chat_with_ollama(
        base_url="http://localhost:11434",
        model="qwen3:4b",
        system_prompt="sys",
        user_prompt="user",
    )
    assert active_url == "http://172.25.0.1:11434"
    assert calls[0][1]["think"] is False
    assert calls[0][1]["model"] == "qwen3:4b"
    assert "SELECT 1" in content


def test_query_returns_clear_503_when_ollama_unreachable_or_model_missing(tmp_path: Path, monkeypatch) -> None:
    app, _ = _make_app(tmp_path)
    monkeypatch.setattr("app.ollama_client.detect_wsl2_host_ip", lambda: None)

    def _connect_fail(*_args, **_kwargs):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr("app.ollama_client.httpx.post", _connect_fail)

    with TestClient(app) as client:
        res = client.post("/api/query", json={"prompt": "What is the weather in Tokyo?"})
        assert res.status_code == 503
        assert "OLLAMA_VULKAN=1" in res.json()["detail"]

    class _MissingModelResp:
        status_code = 404
        text = '{"error":"model \'qwen3:8b\' not found"}'

        @staticmethod
        def json():
            return {"error": "model 'qwen3:8b' not found"}

    monkeypatch.setenv("OLLAMA_MODEL", "qwen3:8b")
    monkeypatch.setattr("app.ollama_client.httpx.post", lambda *_a, **_kw: _MissingModelResp())

    with TestClient(app) as client:
        res = client.post("/api/query", json={"prompt": "What is the weather in Tokyo?"})
        assert res.status_code == 503
        assert "ollama pull qwen3:8b" in res.json()["detail"]
