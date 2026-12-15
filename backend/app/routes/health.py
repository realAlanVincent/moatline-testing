"""Liveness (/healthz) and database/policy readiness (/readyz) probe endpoints.
Registered in main.py for health checks and startup verification."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import PolicyConfig
from app.db import get_db
from app.schemas import HealthzResponse, ReadyzResponse

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthzResponse)
def healthz() -> HealthzResponse:
    """Fast liveness check without touching the database."""
    return HealthzResponse(status="ok", service="moatline")


@router.get("/readyz", responses={200: {"model": ReadyzResponse}, 503: {"model": ReadyzResponse}})
def readyz(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Verify policy is loaded and the database answers SELECT 1."""
    policy = getattr(request.app.state, "policy", None)
    if not isinstance(policy, PolicyConfig):
        body = ReadyzResponse(status="not_ready", database="unknown", detail="Policy not loaded")
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))

    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        body = ReadyzResponse(
            status="not_ready", database="unavailable", policy_version=policy.version,
            detail=f"Database check failed: {exc}",
        )
        return JSONResponse(status_code=503, content=body.model_dump(exclude_none=True))

    body = ReadyzResponse(status="ready", database="ok", policy_version=policy.version)
    return JSONResponse(status_code=200, content=body.model_dump(exclude_none=True))
