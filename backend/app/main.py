"""Creates the FastAPI application, registers CORS and route modules, and initializes the DB on startup.
Entrypoint for uvicorn (app.main:app) and factory create_app() for tests."""

import os
from collections.abc import Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session, sessionmaker

from app.config import PolicyConfig, get_settings, load_policy, parse_cors_origins
from app.db import init_db, make_session_factory
from app.routes import approvals, audit, control, evaluate, health, sandbox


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
        db_url = (
            active_policy.sandbox.database_url
            if active_policy.sandbox.enabled and active_policy.sandbox.database_url
            else get_settings().database_url
        )
        active_sf = make_session_factory(db_url)

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        init_db(
            fastapi_app.state.session_factory,
            seed_demo_orders=fastapi_app.state.policy.sandbox.enabled,
        )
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

    for router in (health.router, evaluate.router, control.router, audit.router, approvals.router, sandbox.router):
        fastapi_app.include_router(router)
    return fastapi_app


app = create_app()
