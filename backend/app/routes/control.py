"""Gateway control endpoints: /api/status, /api/kill-switch, /api/policy, and /api/stats.
Registered in main.py and consumed by the frontend TopBar and OverviewPage."""

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.auth import configured_api_key, require_api_key
from app.db import get_db
from app.firewall.kill_switch import is_killed, set_killed
from app.firewall.ml_scanner import get_active_onnx_model_id
from app.models import ApprovalRequest, AuditLog
from app.ollama_client import probe_ollama_status
from app.routes.approvals import list_approvals
from app.routes.audit import list_logs, verify_audit_chain
from app.schemas import DashboardResponse, KillSwitchRequest, StatsResponse, StatusResponse

router = APIRouter(prefix="/api", tags=["control"])


def _build_status(request: Request, db: Session, *, killed: bool) -> StatusResponse:
    policy = getattr(request.app.state, "policy", None)
    sandbox = getattr(policy, "sandbox", None)
    ollama = probe_ollama_status(
        getattr(sandbox, "ollama_base_url", None),
        getattr(sandbox, "model", None),
        timeout=0.25,
    )
    dialect = db.get_bind().dialect.name
    db_backend = "pgvector" if dialect == "postgresql" else dialect
    active_ml = get_active_onnx_model_id()
    if "mguard-int8" in active_ml:
        ml_label = "mguard-int8"
    elif active_ml.startswith("local:"):
        ml_label = active_ml.removeprefix("local:")
    else:
        ml_label = active_ml

    return StatusResponse(
        status="ok",
        killed=killed,
        auth_required=bool(configured_api_key(request)),
        llm_provider="ollama",
        llm_model=ollama.model,
        llm_endpoint=ollama.active_url,
        llm_accel="vulkan" if ollama.vulkan_enabled else "cpu",
        llm_reachable=ollama.reachable,
        llm_model_available=ollama.model_available,
        llm_detail=ollama.detail,
        database_backend=db_backend,
        ml_model=ml_label,
        ml_device="CPUExecutionProvider",
    )


@router.get("/status", response_model=StatusResponse)
def get_status(request: Request, db: Session = Depends(get_db)) -> StatusResponse:
    """Return gateway status, kill switch flag, local Ollama/ML/DB runtime info, and API auth flag."""
    return _build_status(request, db, killed=is_killed(db))


@router.post("/kill-switch", response_model=StatusResponse, dependencies=[Depends(require_api_key)])
def toggle_kill_switch(
    payload: KillSwitchRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> StatusResponse:
    """Enable or disable the persistent global kill switch."""
    killed = set_killed(db, payload.killed)
    return _build_status(request, db, killed=killed)


@router.get("/policy")
def get_policy(request: Request) -> dict[str, Any]:
    """Return active policy configuration with sensitive credentials redacted."""
    return request.app.state.policy.model_dump(
        mode="json",
        exclude={"sandbox": {"database_url"}},
    )


@router.get("/stats", response_model=StatsResponse)
def get_stats(db: Session = Depends(get_db)) -> StatsResponse:
    """Return aggregate counts across audit_logs and pending approval_requests."""
    row = db.execute(
        select(
            func.count(AuditLog.id).label("total"),
            func.coalesce(func.sum(case((AuditLog.decision == "ALLOWED", 1), else_=0)), 0).label("allowed"),
            func.coalesce(func.sum(case((AuditLog.decision == "BLOCKED", 1), else_=0)), 0).label("blocked"),
            func.coalesce(func.sum(case((AuditLog.decision == "APPROVED", 1), else_=0)), 0).label("approved"),
            func.coalesce(func.sum(case((AuditLog.decision == "REQUIRE_APPROVAL", 1), else_=0)), 0).label("require_approval"),
            func.coalesce(func.avg(AuditLog.latency_ms), 0.0).label("avg_latency"),
            func.coalesce(func.avg(AuditLog.risk_score), 0.0).label("avg_risk"),
        )
    ).one()

    total = int(row.total or 0)
    blocked = int(row.blocked or 0)
    pending = int(
        db.scalar(select(func.count(ApprovalRequest.id)).where(ApprovalRequest.status == "PENDING")) or 0
    )
    return StatsResponse(
        total_logs=total,
        allowed=int(row.allowed or 0),
        blocked=blocked,
        approved=int(row.approved or 0),
        require_approval=int(row.require_approval or 0),
        pending_approvals=pending,
        block_rate=round((blocked / total) * 100.0, 2) if total else 0.0,
        avg_latency_ms=round(float(row.avg_latency or 0.0), 4),
        avg_risk_score=round(float(row.avg_risk or 0.0), 2),
    )


@router.get("/dashboard", response_model=DashboardResponse)
def get_dashboard(
    request: Request,
    decision: str | None = Query(default=None),
    q: str | None = Query(default=None),
    approval_status: str | None = Query(default="PENDING"),
    db: Session = Depends(get_db),
) -> DashboardResponse:
    """Return status, stats, logs, approvals, and chain verification in a single DB round-trip."""
    app_filter = None if not approval_status or approval_status.upper() == "ALL" else approval_status
    return DashboardResponse(
        status=get_status(request, db),
        stats=get_stats(db),
        logs=list_logs(limit=100, offset=0, decision=decision, protocol=None, q=q, db=db),
        approvals=list_approvals(status=app_filter, db=db),
        chain=verify_audit_chain(db),
    )


_BENCHMARK_FILES = (
    "regex_baseline.json",
    "tfidf_ml_baseline.json",
    "transformer_onnx_baseline.json",
    "mguard_int8_eval.json",
    "hybrid_cascade_benchmark.json",
    "redteam_before_hardening.json",
    "redteam_after_hardening.json",
    "redteam_mguard_hardened.json",
    "pii_comparison.json",
)


@router.get("/benchmarks")
def get_benchmarks() -> dict[str, Any]:
    """Load and return saved offline benchmark JSON summaries from backend/benchmarks/results/."""
    results_dir = Path(__file__).resolve().parents[2] / "benchmarks" / "results"
    payload: dict[str, Any] = {}
    for filename in _BENCHMARK_FILES:
        path = results_dir / filename
        if path.exists():
            with open(path, encoding="utf-8") as f:
                payload[path.stem] = json.load(f)

    mguard_meta = payload.get("mguard_int8_eval", {})
    cascade_meta = payload.get("hybrid_cascade_benchmark", {})
    payload["provenance"] = {
        "model_id": mguard_meta.get("model_id", "local:mguard-int8"),
        "base_model": "distilbert-base-multilingual-cased",
        "quantization": "FP32 -> Dynamic INT8 QInt8",
        "inference_runtime": "ONNX Runtime CPUExecutionProvider",
        "model_size_mb": mguard_meta.get("model_size_mb", 129.5),
        "dataset": cascade_meta.get("dataset", mguard_meta.get("dataset", "deepset/prompt-injections")),
        "split": cascade_meta.get("split", mguard_meta.get("split", "test")),
        "num_samples": cascade_meta.get("num_samples", mguard_meta.get("num_samples", 116)),
        "scoring_formula": "0.35 * tfidf + 0.65 * mguard-int8 (with low-confidence calibration)",
    }
    return payload
