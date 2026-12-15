"""Optional X-API-Key authentication dependency using constant-time digest checks.
Attached to protected control, evaluation, approval, and sandbox FastAPI routes."""

import hmac

from fastapi import Header, HTTPException, Request

from app.config import get_settings


def configured_api_key(request: Request) -> str | None:
    """Return the active operator API key from app state or environment settings."""
    state_key = getattr(request.app.state, "api_key", None)
    return state_key if state_key is not None else get_settings().api_key


def require_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Enforce X-API-Key authentication whenever MOATLINE_API_KEY is configured."""
    expected = configured_api_key(request)
    if not expected:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing X-API-Key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
