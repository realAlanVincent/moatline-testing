"""Loads runtime environment settings and validates YAML policy files.
Called at startup by main.py, db.py, auth.py, and policy tests."""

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
    """Raised when policy YAML cannot be parsed or validated."""


def parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated CORS origins, falling back to local Vite defaults."""
    if not raw or not raw.strip():
        return DEFAULT_CORS_ORIGINS
    origins = [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]
    return tuple(dict.fromkeys(origins)) or DEFAULT_CORS_ORIGINS


@dataclass(frozen=True)
class Settings:
    database_url: str
    config_path: Path | None
    api_key: str | None
    cors_origins: tuple[str, ...]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load environment variables lazily (safe to clear in tests)."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    raw_cfg = (os.getenv("MOATLINE_CONFIG") or "").strip()
    if raw_cfg:
        candidate = Path(raw_cfg)
        if candidate.exists():
            cfg_path = candidate
        elif not candidate.is_absolute() and (repo_root / candidate).exists():
            cfg_path = repo_root / candidate
        else:
            default_yaml = repo_root / "moatline.yaml"
            cfg_path = default_yaml if default_yaml.exists() else candidate
    else:
        default_yaml = repo_root / "moatline.yaml"
        cfg_path = default_yaml if default_yaml.exists() else None

    return Settings(
        database_url=(os.getenv("DATABASE_URL") or "").strip() or DEFAULT_DATABASE_URL,
        config_path=cfg_path,
        api_key=(os.getenv("MOATLINE_API_KEY") or "").strip() or None,
        cors_origins=parse_cors_origins(os.getenv("MOATLINE_CORS_ORIGINS")),
    )


def reset_settings_cache() -> None:
    """Clear cached settings so tests can override environment variables."""
    get_settings.cache_clear()


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScannersConfig(StrictModel):
    enabled: bool = True
    scan_input: bool = True
    scan_output: bool = True
    disabled_rules: list[str] = Field(default_factory=list)


class SqlFirewallConfig(StrictModel):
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


class ToolRuleConfig(StrictModel):
    action: Literal["allow", "deny", "require_approval"] = "allow"
    validators: list[Literal["sql_firewall"]] = Field(default_factory=list)
    sql_argument: str | None = None
    sql_arguments: list[str] = Field(default_factory=lambda: ["sql", "query"])


class ToolsConfig(StrictModel):
    default_action: Literal["allow", "deny", "require_approval"] = "deny"
    rules: dict[str, ToolRuleConfig] = Field(default_factory=dict)


class ApprovalsConfig(StrictModel):
    enabled: bool = True
    intercept_rules: list[str] = Field(default_factory=lambda: ["TOOL_REQUIRE_APPROVAL"])


class SandboxConfig(StrictModel):
    groq_api_key: str | None = None
    database_url: str | None = None
    model: str = "openai/gpt-oss-120b"

    @field_validator("groq_api_key", "database_url")
    @classmethod
    def _empty_to_none(cls, value: str | None) -> str | None:
        return value.strip() or None if isinstance(value, str) else value


class PolicyConfig(StrictModel):
    version: str = "1"
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    sql_firewall: SqlFirewallConfig = Field(default_factory=SqlFirewallConfig)
    approvals: ApprovalsConfig = Field(default_factory=ApprovalsConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)


def _interpolate(node: Any, env: Mapping[str, str], *, allow_missing: bool = False) -> Any:
    if isinstance(node, dict):
        return {k: _interpolate(v, env, allow_missing=allow_missing or k == "sandbox") for k, v in node.items()}
    if isinstance(node, list):
        return [_interpolate(item, env, allow_missing=allow_missing) for item in node]
    if not isinstance(node, str):
        return node

    def _replace(match: re.Match[str]) -> str:
        name, default = match.groups()
        val = env.get(name)
        if val is not None and val.strip():
            return val.strip()
        if default is not None:
            return default
        if allow_missing:
            return ""
        raise PolicyLoadError(f"Missing required environment variable '{name}' in policy YAML")

    return _ENV_PATTERN.sub(_replace, node)


def load_policy_from_str(yaml_content: str, *, env: Mapping[str, str] | None = None) -> PolicyConfig:
    """Parse YAML policy content, expand ${ENV_VAR} placeholders, and validate schema."""
    try:
        raw = yaml.safe_load(yaml_content)
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyLoadError("Policy YAML root must be a non-empty mapping")

    expanded = _interpolate(raw, os.environ if env is None else env)
    try:
        return PolicyConfig.model_validate(expanded)
    except ValidationError as exc:
        raise PolicyLoadError(f"Invalid policy configuration: {exc}") from exc


def load_policy(path: str | Path | None = None, *, env: Mapping[str, str] | None = None) -> PolicyConfig:
    """Load and validate a Moatline YAML policy file."""
    target = Path(path) if path is not None else (get_settings().config_path or Path("moatline.yaml"))
    return load_policy_from_str(target.read_text(encoding="utf-8"), env=env)
