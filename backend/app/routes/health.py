"""Liveness (/healthz) and database/policy readiness (/readyz) probe endpoints.
Registered in main.py for Docker, Nginx, and startup launcher checks."""

import inspect

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.config import PolicyConfig
from app.db import get_db
from app.schemas import HealthzResponse, ReadyzResponse

router = APIRouter(tags=["health"])


def _probe_db(request: Request) -> None:
    override = request.app.dependency_overrides.get(get_db)
    if override is not None:
        dep = override()
        if inspect.isgenerator(dep):
            try:
                next(dep).execute(text("SELECT 1"))
            finally:
                dep.close()
        else:
            dep.execute(text("SELECT 1"))
        return

    session_factory = getattr(request.app.state, "session_factory", None)
    if session_factory is None:
        raise RuntimeError("Database session factory is not configured")
    with session_factory() as db:
        db.execute(text("SELECT 1"))


@router.get("/healthz", response_model=HealthzResponse)
def healthz() -> HealthzResponse:
    """Fast unauthenticated liveness check without database dependency."""
    return HealthzResponse(status="ok", service="moatline")


@router.get("/readyz", responses={200: {"model": ReadyzResponse}, 503: {"model": ReadyzResponse}})
def readyz(request: Request) -> JSONResponse:
    """Verify policy is loaded and the database responds to SELECT 1."""
    policy = getattr(request.app.state, "policy", None)
    if not isinstance(policy, PolicyConfig):
        body = ReadyzResponse(status="not_ready", database="unknown", detail="Policy not loaded")
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))

    try:
        _probe_db(request)
    except Exception as exc:
        body = ReadyzResponse(
            status="not_ready",
            database="unavailable",
            policy_version=policy.version,
            detail=f"Database check failed: {exc}",
        )
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))

    body = ReadyzResponse(status="ready", database="ok", policy_version=policy.version)
    return JSONResponse(status_code=200, content=body.model_dump(exclude_none=True))
