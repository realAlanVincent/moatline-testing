"""Defines Pydantic request and response models for all FastAPI endpoints.
Imported by routes/health.py, evaluate.py, control.py, audit.py, approvals.py, and sandbox.py."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _OrmSchema(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class HealthzResponse(BaseModel):
    status: str
    service: str


class ReadyzResponse(BaseModel):
    status: str
    database: str
    policy_version: str | None = None
    detail: str | None = None


class EvaluateRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    protocol: str = Field(default="http", min_length=1, max_length=20)
    input_text: str | None = None
    actor: str | None = Field(default=None, max_length=120)
    approval_id: int | None = None


class ScanOutputRequest(BaseModel):
    output_text: str
    tool_name: str = Field(default="output_scan", min_length=1, max_length=120)
    protocol: str = Field(default="http", min_length=1, max_length=20)
    actor: str | None = Field(default=None, max_length=120)


class ScanFindingResponse(BaseModel):
    scanner: str
    rule_id: str
    severity: str = "high"
    message: str = ""
    field: str | None = None


class GuardVerdictResponse(BaseModel):
    decision: str
    rule_triggered: str
    reason: str = ""
    sanitized_arguments: dict[str, Any] | None = None
    findings: list[ScanFindingResponse] = Field(default_factory=list)
    audit_id: int | None = None
    curr_hash: str | None = None
    approval_id: int | None = None
    latency_ms: float = 0.0
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)


class KillSwitchRequest(BaseModel):
    killed: bool


class StatusResponse(BaseModel):
    status: str
    killed: bool
    auth_required: bool = False
    llm_provider: str = "ollama"
    llm_model: str = "qwen3:4b"
    llm_endpoint: str = "http://localhost:11434"
    llm_accel: str = "vulkan"
    llm_reachable: bool = False
    llm_model_available: bool = False
    llm_detail: str | None = None
    database_backend: str = "sqlite"
    ml_model: str = "tfidf-fallback"
    ml_device: str = "CPUExecutionProvider"


class StatsResponse(BaseModel):
    total_logs: int
    allowed: int
    blocked: int
    approved: int
    require_approval: int
    pending_approvals: int
    block_rate: float
    avg_latency_ms: float
    avg_risk_score: float = 0.0


class AuditLogEntry(_OrmSchema):
    id: int
    timestamp: datetime
    protocol: str
    tool_name: str
    actor: str | None
    user_prompt: str
    generated_sql: str
    request_payload: str
    decision: str
    rule_triggered: str
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: str = "{}"
    latency_ms: float
    prev_hash: str
    curr_hash: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    broken_id: int | None
    tampered_ids: list[int] = Field(default_factory=list)
    total_logs: int


class ApprovalDecisionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=1000)


class ApprovalEntry(_OrmSchema):
    id: int
    status: str
    protocol: str
    tool_name: str
    actor: str | None
    user_prompt: str
    generated_sql: str
    request_payload: str
    request_fingerprint: str = ""
    rule_triggered: str
    reason: str
    risk_score: int = 0
    risk_breakdown: str = "{}"
    reviewer_note: str | None
    audit_id: int | None
    created_at: datetime
    decided_at: datetime | None
    consumed_at: datetime | None = None


class QueryRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=2000)


class QueryResponse(BaseModel):
    tool_name: str = "sql_query"
    arguments: dict[str, Any] = Field(default_factory=dict)
    assistant_message: str = ""
    decision: str
    rule_triggered: str
    generated_sql: str
    rows: list[dict[str, Any]] = Field(default_factory=list)
    audit_id: int | None = None
    curr_hash: str | None = None
    approval_id: int | None = None
    risk_score: int = 0
    detection_layer: str = "deterministic"
    risk_breakdown: dict[str, Any] = Field(default_factory=dict)


class ExecuteApprovalResponse(BaseModel):
    approval: ApprovalEntry
    decision: str
    rule_triggered: str
    audit_id: int | None = None
    affected_rows: int = 0
    rows: list[dict[str, Any]] = Field(default_factory=list)
    sent_email: dict[str, Any] | None = None
    refunded_invoice: dict[str, Any] | None = None
    message: str


TamperField = Literal["decision", "generated_sql", "user_prompt", "rule_triggered", "risk_score", "detection_layer"]


class SandboxTamperRequest(BaseModel):
    log_id: int | None = None
    field: TamperField = "decision"
    new_value: str | None = Field(default=None, max_length=4000)


class SandboxTamperResponse(BaseModel):
    log_id: int
    field: TamperField
    previous_value: str
    new_value: str
    stored_hash: str
    message: str


class SandboxSeedResponse(BaseModel):
    seeded_count: int
    pending_approvals_created: int
    chain_valid: bool
    total_logs: int


class SandboxResetResponse(BaseModel):
    reset: bool
    audit_logs_cleared: int
    approvals_cleared: int
    killed: bool
    chain_valid: bool


class DashboardResponse(BaseModel):
    status: StatusResponse
    stats: StatsResponse
    logs: list[AuditLogEntry]
    approvals: list[ApprovalEntry]
    chain: AuditVerifyResponse
