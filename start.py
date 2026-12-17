#!/usr/bin/env python3
"""Single-command launcher starting Postgres (if local), FastAPI backend, and Vite frontend.
Run via `python3 start.py`."""

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Sequence
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
FRONTEND_DIR = ROOT_DIR / "frontend"


def _read_env_value(name: str, env: dict[str, str] | None = None) -> str | None:
    src = env if env is not None else os.environ
    if val := (src.get(name) or "").strip():
        return val
    env_file = BACKEND_DIR / ".env"
    if not env_file.exists():
        return None
    for line in env_file.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or "=" not in clean:
            continue
        k, _, v = clean.partition("=")
        if k.strip() == name:
            return v.strip().strip("'\"") or None
    return None


def _is_local_db(url: str | None) -> bool:
    if not url or not url.strip():
        return True
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower().split("+")[0] == "sqlite":
        return False
    return parsed.hostname in {None, "", "localhost", "127.0.0.1", "::1", "moatline-db"}


def _port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.25)
        return s.connect_ex((host, port)) == 0


def _free_port(label: str, port: int) -> None:
    if not _port_open(port):
        return
    pids: set[int] = set()
    if shutil.which("lsof"):
        out = subprocess.run(["lsof", f"-tiTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True, check=False).stdout
        pids.update(int(t) for t in out.split() if t.isdigit())
    elif shutil.which("ss"):
        out = subprocess.run(["ss", "-lptn", f"sport = :{port}"], capture_output=True, text=True, check=False).stdout
        pids.update(int(m.group(1)) for m in re.finditer(r"pid=(\d+)", out))
    pids.discard(os.getpid())
    if not pids:
        sys.exit(f"Error: {label} port {port} is already in use.")

    print(f"{label} port {port} in use (PID {', '.join(map(str, sorted(pids)))}); stopping...")
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in pids:
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if not _port_open(port):
                return
            time.sleep(0.1)
    sys.exit(f"Error: Timed out freeing {label} port {port}.")


def start_postgres(db_url: str | None) -> None:
    """Start local PostgreSQL Docker container (docker compose postgres or moatline-db) and wait for readiness."""
    port = urllib.parse.urlparse((db_url or "").strip()).port or 5432
    if _port_open(port):
        return

    compose_file = ROOT_DIR / "docker-compose.yml"
    used_compose = False
    if compose_file.exists():
        res = subprocess.run(
            ["docker", "compose", "up", "-d", "--wait", "postgres"],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        used_compose = res.returncode == 0
    if not used_compose:
        res = subprocess.run(["docker", "start", "moatline-db"], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            sys.exit(
                "Error: Failed to start local PostgreSQL container.\n"
                f"Tried `docker compose up -d --wait postgres` and `docker start moatline-db`.\n"
                f"{(res.stderr or res.stdout).strip()}"
            )

    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if _port_open(port):
            if used_compose:
                ready = subprocess.run(
                    ["docker", "compose", "exec", "-T", "postgres", "pg_isready", "-U", "moatline", "-d", "moatline"],
                    cwd=str(ROOT_DIR),
                    capture_output=True,
                    check=False,
                )
                if ready.returncode == 0:
                    return
            else:
                return
        time.sleep(0.25)
    sys.exit("Error: PostgreSQL container started, but did not become ready within 25s.")


def _format_ollama_banner(status_data: dict | bool | None) -> str:
    """Format Ollama endpoint, model, and Vulkan acceleration status from /api/status."""
    data = status_data if isinstance(status_data, dict) else {}
    endpoint = str(data.get("llm_endpoint") or _read_env_value("OLLAMA_BASE_URL") or "http://localhost:11434")
    model = str(data.get("llm_model") or _read_env_value("OLLAMA_MODEL") or "qwen3:4b")
    accel = str(data.get("llm_accel") or ("vulkan" if (_read_env_value("OLLAMA_VULKAN") or "1") != "0" else "cpu"))
    vulkan_note = "OLLAMA_VULKAN=1 (GPU/Vulkan)" if accel == "vulkan" else "OLLAMA_VULKAN=0 (CPU)"
    if data.get("llm_reachable"):
        model_state = "ready" if data.get("llm_model_available") else f"NOT PULLED (run: ollama pull {model})"
        return f"  Ollama: {endpoint} | Model: {model} [{model_state}] | {vulkan_note}"
    detail = data.get("llm_detail") or f"Start Ollama with OLLAMA_VULKAN=1 (or OLLAMA_HOST=0.0.0.0:11434 on Windows host for WSL2)."
    return f"  Ollama: NOT REACHABLE at {endpoint} | Model: {model} | {vulkan_note}\n          {detail}"


def _http_ok(url: str) -> dict | bool:
    try:
        with urllib.request.urlopen(url, timeout=2.0) as resp:
            if resp.status != 200:
                return False
            raw = resp.read().decode("utf-8", errors="ignore")
            return json.loads(raw) if raw.lstrip().startswith("{") else True
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return False


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI options for start.py."""
    parser = argparse.ArgumentParser(description="Start Moatline FastAPI gateway and React console.")
    parser.add_argument("--config", default=None, help="Explicit path to policy YAML file.")
    parser.add_argument("--api-port", type=int, default=8000, help="FastAPI port (default: 8000).")
    parser.add_argument("--ui-port", type=int, default=5173, help="Vite UI port (default: 5173).")
    return parser.parse_args(argv)


def resolve_config_path(args: argparse.Namespace, env: dict[str, str]) -> Path:
    """Resolve active policy YAML path from --config, MOATLINE_CONFIG, or moatline.yaml."""
    if args.config:
        return Path(args.config)
    if existing := env.get("MOATLINE_CONFIG", "").strip():
        return Path(existing)
    return ROOT_DIR / "moatline.yaml"


def _stop_procs(procs: list[subprocess.Popen]) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for proc in procs:
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), sig)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 1.2
        while sig == signal.SIGTERM and time.monotonic() < deadline and any(p.poll() is None for p in procs):
            time.sleep(0.05)


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    uvicorn_bin = BACKEND_DIR / ".venv/bin/uvicorn"
    vite_bin = FRONTEND_DIR / "node_modules/.bin/vite"
    if not uvicorn_bin.exists():
        sys.exit(f"Error: Missing {uvicorn_bin}. Install backend/.venv first.")
    if not vite_bin.exists():
        sys.exit(f"Error: Missing {vite_bin}. Run `npm --prefix frontend install` first.")

    _free_port("Backend API", args.api_port)
    _free_port("Frontend UI", args.ui_port)

    db_url = _read_env_value("DATABASE_URL")
    if _is_local_db(db_url):
        start_postgres(db_url)
    else:
        print("Using external DATABASE_URL; skipping local Postgres container.")

    env = os.environ.copy()
    env["PYTHONPATH"] = "."
    cfg_path = resolve_config_path(args, env)
    env["MOATLINE_CONFIG"] = str(cfg_path)

    ui_env = os.environ.copy()
    if args.api_port != 8000 and not ui_env.get("MOATLINE_API_TARGET"):
        ui_env["MOATLINE_API_TARGET"] = f"http://127.0.0.1:{args.api_port}"

    api_proc = subprocess.Popen([str(uvicorn_bin), "app.main:app", "--host", "0.0.0.0", "--port", str(args.api_port)], cwd=str(BACKEND_DIR), env=env, start_new_session=True)
    ui_proc = subprocess.Popen([str(vite_bin), "--host", "0.0.0.0", "--port", str(args.ui_port), "--strictPort"], cwd=str(FRONTEND_DIR), env=ui_env, start_new_session=True)
    procs = [ui_proc, api_proc]

    stop = False

    def _on_signal(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    status_url = f"http://127.0.0.1:{args.api_port}/api/status"
    ui_url = f"http://127.0.0.1:{args.ui_port}"
    deadline = time.monotonic() + 45.0
    status_data = None
    while time.monotonic() < deadline and not stop:
        if any(p.poll() is not None for p in procs):
            _stop_procs(procs)
            sys.exit("Error: A server exited during startup.")
        status_data = _http_ok(status_url)
        if isinstance(status_data, dict) and _http_ok(ui_url):
            break
        time.sleep(0.1)
    else:
        _stop_procs(procs)
        sys.exit(0 if stop else "Error: Timed out waiting for servers.")

    ollama_banner = _format_ollama_banner(status_data)
    db_backend = status_data.get("database_backend", "postgres") if isinstance(status_data, dict) else "postgres"
    ml_model = status_data.get("ml_model", "mguard-int8") if isinstance(status_data, dict) else "mguard-int8"
    ml_device = status_data.get("ml_device", "CPUExecutionProvider") if isinstance(status_data, dict) else "CPUExecutionProvider"
    print(
        f"\nmoatline is running (100% local-first offline mode):\n"
        f"  UI:     http://localhost:{args.ui_port}\n"
        f"  API:    http://localhost:{args.api_port}\n"
        f"  Policy: {cfg_path.name}\n"
        f"  DB:     {db_backend}\n"
        f"  ML:     {ml_model} ({ml_device})\n"
        f"{ollama_banner}\n"
        f"Press Ctrl+C to stop.\n"
    )

    while not stop and all(p.poll() is None for p in procs):
        time.sleep(0.2)
    print("\nShutting down moatline...")
    _stop_procs(procs)


if __name__ == "__main__":
    main()
