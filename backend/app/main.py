"""Creates the FastAPI application, registers CORS and route modules, and initializes the DB on startup.
Entrypoint for uvicorn (app.main:app) and factory create_app() for tests."""

import os
from collections.abc import Sequence
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session, sessionmaker

from app.config import PolicyConfig, get_settings, load_policy, parse_cors_origins
from app.db import init_db, make_session_factory
from app.routes import approvals, assistant, audit, control, evaluate, health, sandbox


def create_app(
    policy: PolicyConfig | None = None,
    session_factory: sessionmaker[Session] | None = None,
    *,
    api_key: str | None = None,
    cors_origins: Sequence[str] | None = None,
) -> FastAPI:
    """Create and wire the FastAPI gateway application."""
    active_policy = policy if policy is not None else load_policy()
    if session_factory is not None:
        active_sf = session_factory
    else:
        db_url = active_policy.sandbox.database_url or get_settings().database_url
        active_sf = make_session_factory(db_url)

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        init_db(fastapi_app.state.session_factory, seed_demo_orders=True)
        yield

    fastapi_app = FastAPI(title="moatline", lifespan=lifespan)
    fastapi_app.state.policy = active_policy
    fastapi_app.state.session_factory = active_sf
    fastapi_app.state.api_key = api_key

    origins = list(cors_origins) if cors_origins is not None else list(parse_cors_origins(os.getenv("MOATLINE_CORS_ORIGINS")))
    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    for router in (health.router, evaluate.router, control.router, audit.router, approvals.router, sandbox.router, assistant.router):
        fastapi_app.include_router(router)

    static_dir_env = os.getenv("MOATLINE_STATIC_DIR")
    if static_dir_env:
        static_dir = Path(static_dir_env).resolve()
        index_file = static_dir / "index.html"
        if static_dir.is_dir() and index_file.is_file():
            assets_dir = static_dir / "assets"
            if assets_dir.is_dir():
                fastapi_app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

            @fastapi_app.get("/{full_path:path}", include_in_schema=False)
            async def spa_fallback(full_path: str) -> FileResponse:
                normalized = f"/{full_path.lstrip('/')}"
                if (
                    normalized.startswith("/api/")
                    or normalized == "/api"
                    or normalized.startswith("/v1/")
                    or normalized == "/v1"
                    or normalized in {"/healthz", "/readyz"}
                ):
                    raise HTTPException(status_code=404, detail="Not Found")
                candidate = (static_dir / full_path.lstrip("/")).resolve()
                if full_path and candidate.is_file() and candidate.is_relative_to(static_dir):
                    return FileResponse(candidate)
                return FileResponse(index_file)

    return fastapi_app


app = create_app()
