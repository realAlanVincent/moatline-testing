"""Configures the SQLAlchemy engine, session helper, table creation, and demo seed data.
Called by main.py at boot, FastAPI routes via Depends(get_db), and sandbox reset."""

import os
from collections.abc import Generator
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, bindparam, create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base, Order, User

MANAGED_TABLES = ("audit_logs", "approval_requests", "orders", "users", "emails")

DEMO_ORDERS = [
    {"customer_name": "Alice Chen", "item": "Cloud GPU Node (H100)", "amount": 2499.00, "status": "completed"},
    {"customer_name": "Marcus Vance", "item": "Zero-Trust Hardware Key", "amount": 89.50, "status": "shipped"},
    {"customer_name": "Priya Nair", "item": "Enterprise SSD 4TB", "amount": 420.00, "status": "completed"},
    {"customer_name": "Liam O'Connor", "item": "Network Tap Appliance", "amount": 1150.00, "status": "processing"},
    {"customer_name": "Sofia Rossi", "item": "TLS HSM Module", "amount": 3200.00, "status": "completed"},
    {"customer_name": "David Kim", "item": "Rackmount UPS 1500VA", "amount": 640.00, "status": "shipped"},
    {"customer_name": "Elena Petrova", "item": "YubiKey 5C NFC (5-pack)", "amount": 275.00, "status": "completed"},
    {"customer_name": "Noah Williams", "item": "10GbE Managed Switch", "amount": 890.00, "status": "cancelled"},
    {"customer_name": "Hannah Abbott", "item": "Air-Gapped Backup Drive", "amount": 310.00, "status": "processing"},
    {"customer_name": "Omar Farooq", "item": "Server Chassis 2U", "amount": 530.00, "status": "completed"},
]

DEMO_USERS = [
    {"name": "Alice Chen", "email": "alice.chen@acme-ai.io", "role": "VP Engineering", "plan": "Enterprise", "country": "USA"},
    {"name": "Marcus Vance", "email": "marcus.vance@northstar.dev", "role": "Security Lead", "plan": "Pro", "country": "Canada"},
    {"name": "Priya Nair", "email": "priya.nair@kinetix.io", "role": "Platform Architect", "plan": "Enterprise", "country": "India"},
    {"name": "Liam O'Connor", "email": "liam.oconnor@dublinnet.ie", "role": "NetOps Manager", "plan": "Pro", "country": "Ireland"},
    {"name": "Sofia Rossi", "email": "sofia.rossi@veritassec.it", "role": "CISO", "plan": "Enterprise", "country": "Italy"},
    {"name": "David Kim", "email": "david.kim@seoulcloud.kr", "role": "SRE Lead", "plan": "Pro", "country": "South Korea"},
    {"name": "Elena Petrova", "email": "elena.petrova@nordicvault.fi", "role": "IAM Admin", "plan": "Enterprise", "country": "Finland"},
    {"name": "Noah Williams", "email": "noah.williams@oakridge.org", "role": "DevOps Engineer", "plan": "Starter", "country": "UK"},
    {"name": "Hannah Abbott", "email": "hannah.abbott@greenfield.co", "role": "Compliance Officer", "plan": "Pro", "country": "Australia"},
    {"name": "Omar Farooq", "email": "omar.farooq@crescentops.ae", "role": "Infra Director", "plan": "Enterprise", "country": "UAE"},
]


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for SQLite or PostgreSQL."""
    if database_url.startswith("sqlite"):
        return create_engine(database_url, connect_args={"check_same_thread": False})
    pool_opts: dict[str, Any] = {"pool_pre_ping": True}
    if os.getenv("VERCEL"):
        pool_opts.update({"pool_size": 2, "max_overflow": 3})
    return create_engine(database_url, **pool_opts)


def make_session_factory(database_url: str) -> sessionmaker[Session]:
    """Build a SQLAlchemy session factory bound to the database URL."""
    return sessionmaker(bind=create_db_engine(database_url), autocommit=False, autoflush=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """Open one DB session per HTTP request and close it when done."""
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def seed_orders(db: Session) -> int:
    """Insert demo orders and users if those tables are empty."""
    inserted = 0
    if db.scalar(select(Order.id).limit(1)) is None:
        db.add_all([Order(**row) for row in DEMO_ORDERS])
        inserted += len(DEMO_ORDERS)
    if db.scalar(select(User.id).limit(1)) is None:
        db.add_all([User(**row) for row in DEMO_USERS])
        inserted += len(DEMO_USERS)
    if inserted:
        db.commit()
    return inserted


def reset_table_sequences(db: Session, tables: tuple[str, ...] = MANAGED_TABLES) -> None:
    """Reset auto-increment IDs back to 1 when clearing sandbox tables."""
    valid = [name for name in tables if name in MANAGED_TABLES]
    if not valid:
        return
    dialect = db.get_bind().dialect.name
    if dialect == "postgresql":
        db.execute(
            text(
                "SELECT setval(pg_get_serial_sequence(t, 'id'), 1, false) "
                "FROM unnest(CAST(:tables AS text[])) AS t "
                "WHERE pg_get_serial_sequence(t, 'id') IS NOT NULL"
            ),
            {"tables": valid},
        )
    elif dialect == "sqlite" and db.scalar(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence' LIMIT 1")):
        stmt = text("DELETE FROM sqlite_sequence WHERE name IN :names").bindparams(bindparam("names", expanding=True))
        db.execute(stmt, {"names": valid})


_COLUMN_MIGRATIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "audit_logs": (
        ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
        ("detection_layer", "VARCHAR(40) NOT NULL DEFAULT 'deterministic'"),
        ("risk_breakdown", "TEXT NOT NULL DEFAULT '{}'"),
    ),
    "approval_requests": (
        ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
        ("risk_breakdown", "TEXT NOT NULL DEFAULT '{}'"),
    ),
}


def _ensure_missing_columns(db: Session) -> None:
    """Idempotently add new columns to existing SQLite or PostgreSQL tables."""
    bind = db.get_bind()
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())
    altered = False

    for table, columns in _COLUMN_MIGRATIONS.items():
        if table not in existing_tables:
            continue
        present = {col["name"] for col in inspector.get_columns(table)}
        for col_name, col_ddl in columns:
            if col_name not in present:
                db.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_ddl}"))
                altered = True

    if altered:
        db.commit()


def init_db(session_factory: sessionmaker[Session], *, seed_demo_orders: bool = False) -> None:
    """Create missing database tables, migrate new columns, and optionally seed demo orders/users."""
    with session_factory() as db:
        Base.metadata.create_all(bind=db.get_bind())
        _ensure_missing_columns(db)
        if seed_demo_orders:
            seed_orders(db)
