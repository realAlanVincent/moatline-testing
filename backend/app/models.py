"""Defines the 4 SQLAlchemy ORM tables: SystemState, Order, AuditLog, and ApprovalRequest.
Imported by db.py, firewall modules, and API route handlers."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    """Base class for all Moatline database tables."""


class SystemState(Base):
    """Persistent key-value operational flags (e.g., global kill_switch)."""

    __tablename__ = "system_state"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(256), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class Order(Base):
    """Demo orders table queried in Sandbox mode."""

    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    customer_name: Mapped[str] = mapped_column(String(120), nullable=False)
    item: Mapped[str] = mapped_column(String(160), nullable=False)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(40), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )


class AuditLog(Base):
    """Tamper-evident SHA-256 hash-chained log recording every gateway decision."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    protocol: Mapped[str] = mapped_column(String(20), default="http", nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), default="sql_query", nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    user_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    generated_sql: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)
    rule_triggered: Mapped[str] = mapped_column(String(120), nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    curr_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class ApprovalRequest(Base):
    """Human-in-the-Loop (HITL) approval queue entry for paused tool calls."""

    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    status: Mapped[str] = mapped_column(String(20), default="PENDING", nullable=False)
    protocol: Mapped[str] = mapped_column(String(20), default="http", nullable=False)
    tool_name: Mapped[str] = mapped_column(String(120), nullable=False)
    actor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    user_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    generated_sql: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_payload: Mapped[str] = mapped_column(Text, default="", nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    rule_triggered: Mapped[str] = mapped_column(String(120), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reviewer_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    audit_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
