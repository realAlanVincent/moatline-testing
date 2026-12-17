"""Loads runtime environment settings and validates the moatline.yaml policy file.
Called at startup by main.py, auth.py, and unit tests."""

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import sqlglot
import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

DEFAULT_DATABASE_URL = "sqlite:///./moatline.db"
DEFAULT_CORS_ORIGINS = ("http://localhost:5173", "http://127.0.0.1:5173")
_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}")


class PolicyLoadError(ValueError):
    """Raised when moatline.yaml cannot be parsed or fails validation."""


def parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Split comma-separated CORS origins, falling back to local Vite dev origins."""
    origins = [item.strip().rstrip("/") for item in (raw or "").split(",") if item.strip()]
    return tuple(dict.fromkeys(origins)) or DEFAULT_CORS_ORIGINS


@dataclass(frozen=True)
class Settings:
    database_url: str
    config_path: Path | None
    api_key: str | None
    cors_origins: tuple[str, ...]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Read DATABASE_URL, MOATLINE_CONFIG, MOATLINE_API_KEY, and CORS settings from env."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    raw_cfg = (os.getenv("MOATLINE_CONFIG") or "").strip()
    cfg_path = Path(raw_cfg) if raw_cfg else (repo_root / "moatline.yaml")
    if not cfg_path.is_absolute() and not cfg_path.exists() and (repo_root / cfg_path).exists():
        cfg_path = repo_root / cfg_path
    if not cfg_path.exists():
        default_yaml = repo_root / "moatline.yaml"
        cfg_path = default_yaml if default_yaml.exists() else None

    return Settings(
        database_url=(os.getenv("DATABASE_URL") or "").strip() or DEFAULT_DATABASE_URL,
        config_path=cfg_path,
        api_key=(os.getenv("MOATLINE_API_KEY") or "").strip() or None,
        cors_origins=parse_cors_origins(os.getenv("MOATLINE_CORS_ORIGINS")),
    )


def reset_settings_cache() -> None:
    """Clear cached settings so tests can change env vars."""
    get_settings.cache_clear()


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScannersConfig(_StrictModel):
    enabled: bool = True
    scan_input: bool = True
    scan_output: bool = True
    disabled_rules: list[str] = Field(default_factory=list)


class SqlFirewallConfig(_StrictModel):
    enabled: bool = True
    dialect: str = "postgres"
    allow_multi_statement: bool = False
    allow_writable_cte: bool = False
    allowed_operations: list[str] = Field(default_factory=lambda: ["select"])
    allowed_schemas: list[str] = Field(default_factory=list)
    allowed_tables: list[str] = Field(default_factory=list)
    blocked_tables: list[str] = Field(default_factory=list)
    blocked_functions: list[str] = Field(default_factory=list)
    max_limit: int | None = Field(default=1000, gt=0)
    require_limit: bool = False

    @field_validator("dialect")
    @classmethod
    def _validate_dialect(cls, value: str) -> str:
        norm = "postgres" if value.strip().lower() == "postgresql" else value.strip().lower()
        sqlglot.Dialect.get_or_raise(norm)
        return norm

    @field_validator("allowed_operations", "allowed_schemas", "allowed_tables", "blocked_tables", "blocked_functions")
    @classmethod
    def _normalize_items(cls, value: list[str]) -> list[str]:
        return [item.strip().lower() for item in value if item.strip()]


class ToolRuleConfig(_StrictModel):
    action: Literal["allow", "deny", "require_approval"] = "allow"
    validators: list[Literal["sql_firewall"]] = Field(default_factory=list)
    sql_argument: str | None = None
    sql_arguments: list[str] = Field(default_factory=lambda: ["sql", "query"])


class ToolsConfig(_StrictModel):
    default_action: Literal["allow", "deny", "require_approval"] = "deny"
    rules: dict[str, ToolRuleConfig] = Field(default_factory=dict)


class ApprovalsConfig(_StrictModel):
    enabled: bool = True
    intercept_rules: list[str] = Field(default_factory=lambda: ["TOOL_REQUIRE_APPROVAL"])


class SandboxConfig(_StrictModel):
    ollama_base_url: str = "http://localhost:11434"
    database_url: str | None = None
    model: str = "qwen3:4b"

    @field_validator("database_url")
    @classmethod
    def _empty_to_none(cls, value: str | None) -> str | None:
        return value.strip() or None if isinstance(value, str) else value

    @field_validator("ollama_base_url", "model")
    @classmethod
    def _strip_or_default(cls, value: str, info: Any) -> str:
        cleaned = value.strip() if isinstance(value, str) else ""
        if cleaned:
            return cleaned.rstrip("/") if info.field_name == "ollama_base_url" else cleaned
        return "http://localhost:11434" if info.field_name == "ollama_base_url" else "qwen3:4b"


class AiFirewallConfig(_StrictModel):
    enabled: bool = True
    ml_enabled: bool = True
    use_transformer: bool = True
    pii_ner_enabled: bool = True
    anomaly_enabled: bool = True
    medium_risk_threshold: int = Field(default=50, ge=0, le=100)
    high_risk_threshold: int = Field(default=75, ge=0, le=100)
    anomaly_window_seconds: int = Field(default=300, gt=0)


class PolicyConfig(_StrictModel):
    version: str = "1"
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    sql_firewall: SqlFirewallConfig = Field(default_factory=SqlFirewallConfig)
    approvals: ApprovalsConfig = Field(default_factory=ApprovalsConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    ai_firewall: AiFirewallConfig = Field(default_factory=AiFirewallConfig)


def _expand_env(yaml_text: str, env: Mapping[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        name, default = match.groups()
        val = env.get(name, "").strip()
        return val or (default if default is not None else "")

    return _ENV_PATTERN.sub(_replace, yaml_text)


def load_policy_from_str(yaml_content: str, *, env: Mapping[str, str] | None = None) -> PolicyConfig:
    """Parse YAML policy content, substitute ${VAR:-default} placeholders, and validate schema."""
    expanded = _expand_env(yaml_content, os.environ if env is None else env)
    try:
        raw: Any = yaml.safe_load(expanded)
        if not isinstance(raw, dict):
            raise PolicyLoadError("Policy YAML root must be a mapping")
        return PolicyConfig.model_validate(raw)
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyLoadError(f"Invalid policy configuration: {exc}") from exc


def load_policy(path: str | Path | None = None, *, env: Mapping[str, str] | None = None) -> PolicyConfig:
    """Read and validate a Moatline YAML policy file."""
    target = Path(path) if path is not None else (get_settings().config_path or Path("moatline.yaml"))
    return load_policy_from_str(target.read_text(encoding="utf-8"), env=env)
