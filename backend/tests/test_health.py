"""Tests for /healthz, /readyz probes, CORS configuration, and start.py launcher helpers.
Tests routes/health.py and start.py argument/port checks."""

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.config import load_policy, reset_settings_cache
from app.db import get_db, make_session_factory
from app.main import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def test_healthz_and_readyz_probes(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'health.db'}")
    policy = load_policy(REPO_ROOT / "moatline.yaml", env={})
    app = create_app(policy=policy, session_factory=sf, api_key="operator-key")

    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok", "service": "moatline"}
        assert client.get("/readyz").json() == {"status": "ready", "database": "ok", "policy_version": "1"}

        class BrokenSession:
            def execute(self, *_args, **_kwargs):
                raise OperationalError("SELECT 1", {}, Exception("connection refused"))

        app.dependency_overrides[get_db] = lambda: iter([BrokenSession()])
        bad_db = client.get("/readyz")
        assert bad_db.status_code == 503
        assert bad_db.json()["database"] == "unavailable"

        app.dependency_overrides.clear()
        app.state.policy = None
        assert client.get("/readyz").status_code == 503


def test_cors_origins_override(tmp_path: Path, monkeypatch):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'cors.db'}")
    policy = load_policy(REPO_ROOT / "moatline.yaml", env={})

    monkeypatch.setenv("MOATLINE_CORS_ORIGINS", "http://localhost:3000, https://app.example.com/")
    reset_settings_cache()
    app = create_app(policy=policy, session_factory=sf)
    with TestClient(app) as client:
        ok = client.get("/healthz", headers={"Origin": "http://localhost:3000"})
        assert ok.headers.get("access-control-allow-origin") == "http://localhost:3000"
        blocked = client.get("/healthz", headers={"Origin": "https://evil.example.com"})
        assert "access-control-allow-origin" not in blocked.headers

    monkeypatch.delenv("MOATLINE_CORS_ORIGINS", raising=False)
    reset_settings_cache()


def test_start_launcher_config_resolution():
    spec = importlib.util.spec_from_file_location("moatline_start", REPO_ROOT / "start.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.resolve_config_path(mod.parse_args([]), {}) == REPO_ROOT / "moatline.sandbox.yaml"
    assert mod.resolve_config_path(mod.parse_args(["--zero-trust"]), {}) == REPO_ROOT / "moatline.yaml"
