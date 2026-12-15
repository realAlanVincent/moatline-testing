"""Vercel Python serverless entrypoint exposing the Moatline FastAPI application.
Routes /api/*, /v1/*, /healthz, and /readyz via vercel.json."""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import app  # noqa: E402, F401
