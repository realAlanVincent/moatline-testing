"""Local Ollama client helpers: WSL2 host-gateway fallback, model checks, and /api/chat calls.
Used by routes/assistant.py and routes/control.py."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "qwen3:4b"
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)


@dataclass(frozen=True)
class OllamaEndpointStatus:
    """Resolved Ollama runtime status for diagnostics and /api/status."""

    configured_url: str
    active_url: str
    model: str
    vulkan_enabled: bool
    reachable: bool
    model_available: bool
    via_wsl2_gateway: bool
    wsl2_gateway_ip: str | None = None
    detail: str | None = None


def is_wsl2() -> bool:
    """Return True when running inside WSL2."""
    proc_ver = Path("/proc/version")
    if proc_ver.is_file():
        text = proc_ver.read_text(encoding="utf-8", errors="ignore").lower()
        if "microsoft" in text or "wsl" in text:
            return True
    return bool(os.getenv("WSL_DISTRO_NAME") or os.getenv("WSL_INTEROP"))


def detect_wsl2_host_ip() -> str | None:
    """Best-effort detection of the Windows host gateway IP from inside WSL2."""
    if not is_wsl2():
        return None
    try:
        res = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        for line in res.stdout.splitlines():
            match = re.search(r"\bvia\s+(\d{1,3}(?:\.\d{1,3}){3})\b", line)
            if match:
                return match.group(1)
    except (OSError, subprocess.SubprocessError):
        pass

    resolv = Path("/etc/resolv.conf")
    if resolv.is_file():
        for line in resolv.read_text(encoding="utf-8", errors="ignore").splitlines():
            match = re.match(r"^\s*nameserver\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$", line)
            if match and not match.group(1).startswith("127."):
                return match.group(1)
    return None


def _is_loopback_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def _replace_host(url: str, new_host: str) -> str:
    parsed = urlparse(url)
    port = f":{parsed.port}" if parsed.port else ""
    netloc = f"{new_host}{port}"
    return urlunparse(parsed._replace(netloc=netloc))


def _candidate_urls(base_url: str) -> list[tuple[str, bool, str | None]]:
    """Return ordered (url, via_wsl2_gateway, wsl2_ip) candidates to try."""
    clean = (base_url or DEFAULT_OLLAMA_BASE_URL).strip().rstrip("/") or DEFAULT_OLLAMA_BASE_URL
    candidates: list[tuple[str, bool, str | None]] = [(clean, False, None)]
    if _is_loopback_url(clean):
        wsl_ip = detect_wsl2_host_ip()
        if wsl_ip:
            alt = _replace_host(clean, wsl_ip)
            if alt != clean:
                candidates.append((alt, True, wsl_ip))
    return candidates


def resolve_ollama_settings(
    policy_base_url: str | None = None,
    policy_model: str | None = None,
) -> tuple[str, str, bool]:
    """Resolve active (base_url, model, vulkan_enabled) from env with policy fallback."""
    base_url = (os.getenv("OLLAMA_BASE_URL") or policy_base_url or DEFAULT_OLLAMA_BASE_URL).strip().rstrip("/")
    model = (os.getenv("OLLAMA_MODEL") or policy_model or DEFAULT_OLLAMA_MODEL).strip()
    vulkan_raw = (os.getenv("OLLAMA_VULKAN") or "1").strip().lower()
    vulkan_enabled = vulkan_raw not in {"0", "false", "no", "off"}
    return base_url or DEFAULT_OLLAMA_BASE_URL, model or DEFAULT_OLLAMA_MODEL, vulkan_enabled


def _model_matches(installed_names: list[str], target_model: str) -> bool:
    target = target_model.strip()
    if target in installed_names:
        return True
    if ":" not in target and f"{target}:latest" in installed_names:
        return True
    return False


def probe_ollama_status(
    base_url: str | None = None,
    model: str | None = None,
    *,
    timeout: float = 0.75,
) -> OllamaEndpointStatus:
    """Quickly probe Ollama /api/tags (with WSL2 gateway fallback) without raising."""
    cfg_url, active_model, vulkan_enabled = resolve_ollama_settings(base_url, model)
    candidates = _candidate_urls(cfg_url)
    wsl_ip = next((ip for _, _, ip in candidates if ip), None)

    for url, via_wsl, _ in candidates:
        try:
            resp = httpx.get(f"{url}/api/tags", timeout=timeout)
            if resp.status_code == 200:
                payload = resp.json()
                models = [
                    str(item.get("name"))
                    for item in (payload.get("models") or [])
                    if isinstance(item, dict) and item.get("name")
                ]
                has_model = _model_matches(models, active_model)
                detail = (
                    None
                    if has_model
                    else f"Model '{active_model}' not found in Ollama. Run: ollama pull {active_model}"
                )
                return OllamaEndpointStatus(
                    configured_url=cfg_url,
                    active_url=url,
                    model=active_model,
                    vulkan_enabled=vulkan_enabled,
                    reachable=True,
                    model_available=has_model,
                    via_wsl2_gateway=via_wsl,
                    wsl2_gateway_ip=wsl_ip,
                    detail=detail,
                )
        except Exception:
            continue

    hint = (
        f" (also checked WSL2 host gateway {wsl_ip}; on Windows set OLLAMA_HOST=0.0.0.0:11434)"
        if wsl_ip
        else ""
    )
    return OllamaEndpointStatus(
        configured_url=cfg_url,
        active_url=cfg_url,
        model=active_model,
        vulkan_enabled=vulkan_enabled,
        reachable=False,
        model_available=False,
        via_wsl2_gateway=False,
        wsl2_gateway_ip=wsl_ip,
        detail=f"Ollama unreachable at {cfg_url}{hint}. Start Ollama with OLLAMA_VULKAN=1.",
    )


def strip_thinking_and_fences(raw: str) -> str:
    """Strip any Qwen3 <think> blocks and markdown code fences from model output."""
    cleaned = _THINK_BLOCK_RE.sub("", raw or "").strip()
    cleaned = re.sub(r"^```(?:json|sql)?\s*|\s*```$", "", cleaned, flags=re.IGNORECASE).strip()
    return cleaned


def chat_with_ollama(
    *,
    base_url: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout: float = 60.0,
) -> tuple[str, str]:
    """Send a non-streaming /api/chat request (with think=false for Qwen3) and return (content, active_url)."""
    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "think": False,
        "format": "json",
        "options": {
            "temperature": 0.0,
            "num_predict": 600,
        },
    }

    last_exc: Exception | None = None
    candidates = _candidate_urls(base_url)
    for url, _, _ in candidates:
        try:
            resp = httpx.post(f"{url}/api/chat", json=payload, timeout=timeout)
            if resp.status_code == 404:
                raise LookupError(f"Ollama model '{model}' is not pulled at {url}. Run: ollama pull {model}")
            if resp.status_code >= 400:
                err_msg = ""
                try:
                    err_msg = str(resp.json().get("error") or "")
                except Exception:
                    err_msg = resp.text[:200]
                if "not found" in err_msg.lower():
                    raise LookupError(f"Ollama model '{model}' is not pulled at {url}. Run: ollama pull {model}")
                raise RuntimeError(f"Ollama error ({resp.status_code}) at {url}: {err_msg or 'unknown error'}")
            data = resp.json()
            message = data.get("message") if isinstance(data, dict) else None
            content = str((message or {}).get("content") or "")
            return content, url
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last_exc = exc
            continue

    tried = ", ".join(url for url, _, _ in candidates)
    wsl_ip = next((ip for _, _, ip in candidates if ip), None)
    wsl_hint = (
        f" If Ollama is running on the Windows host, ensure OLLAMA_HOST=0.0.0.0:11434 and Windows firewall allows port 11434 (detected WSL2 gateway {wsl_ip})."
        if wsl_ip
        else ""
    )
    raise ConnectionError(
        f"Could not connect to local Ollama (tried {tried}). Start Ollama with OLLAMA_VULKAN=1.{wsl_hint}"
    ) from last_exc
