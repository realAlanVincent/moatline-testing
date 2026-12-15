"""Configures the SQLAlchemy engine, session dependency, schema startup, and demo orders seed.
Called by main.py at boot, route handlers via Depends(get_db), and sandbox reset."""

import os
from collections.abc import Generator
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, bindparam, create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base, Order

MANAGED_TABLES = ("audit_logs", "approval_requests", "orders")
LEGACY_AUDIT_COLUMNS = ("schema_version", "shadow_blocked", "target_resource")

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


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for SQLite or PostgreSQL."""
    connect_args: dict[str, Any] = {}
    kwargs: dict[str, Any] = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    elif os.getenv("VERCEL"):
        kwargs.update({"pool_pre_ping": True, "pool_size": 2, "max_overflow": 3})
    else:
        kwargs["pool_pre_ping"] = True
    return create_engine(database_url, connect_args=connect_args, **kwargs)


def make_session_factory(database_url: str) -> sessionmaker[Session]:
    """Build a SQLAlchemy sessionmaker bound to the configured database URL."""
    return sessionmaker(bind=create_db_engine(database_url), autocommit=False, autoflush=False)


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a database session from app.state.session_factory and close it afterwards."""
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def seed_orders(db: Session) -> int:
    """Insert demo orders if the orders table is currently empty."""
    if db.scalar(select(Order.id).limit(1)) is not None:
        return 0
    db.add_all([Order(**row) for row in DEMO_ORDERS])
    db.commit()
    return len(DEMO_ORDERS)


def reset_table_sequences(db: Session, tables: tuple[str, ...] = MANAGED_TABLES) -> None:
    """Reset primary key sequences so IDs start at #1 for cleared tables."""
    valid = [name for name in tables if name in MANAGED_TABLES]
    if not valid:
        return
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else ""

    if dialect == "postgresql":
        db.execute(
            text(
                "SELECT setval(pg_get_serial_sequence(t, 'id'), 1, false) "
                "FROM unnest(CAST(:tables AS text[])) AS t "
                "WHERE pg_get_serial_sequence(t, 'id') IS NOT NULL"
            ),
            {"tables": valid},
        )
    elif dialect == "sqlite":
        has_seq = db.scalar(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence' LIMIT 1"))
        if has_seq:
            stmt = text("DELETE FROM sqlite_sequence WHERE name IN :names").bindparams(bindparam("names", expanding=True))
            db.execute(stmt, {"names": valid})


def _drop_legacy_audit_columns(engine: Engine) -> None:
    """Drop removed v2 columns if upgrading an existing database table."""
    inspector = inspect(engine)
    if not inspector.has_table("audit_logs"):
        return
    existing = {col["name"] for col in inspector.get_columns("audit_logs")}
    to_drop = [col for col in LEGACY_AUDIT_COLUMNS if col in existing]
    if not to_drop:
        return
    with engine.begin() as conn:
        for col in to_drop:
            conn.execute(text(f"ALTER TABLE audit_logs DROP COLUMN {col}"))


def init_db(session_factory: sessionmaker[Session], *, seed_demo_orders: bool = False) -> None:
    """Create missing tables, drop legacy columns if present, reset empty sequences, and seed demo orders."""
    with session_factory() as db:
        engine = db.get_bind()
    _drop_legacy_audit_columns(engine)
    Base.metadata.create_all(bind=engine)

    with session_factory() as db:
        exists_sql = ", ".join(f"EXISTS(SELECT 1 FROM {name} LIMIT 1) AS {name}" for name in MANAGED_TABLES)
        row = db.execute(text(f"SELECT {exists_sql}")).mappings().one()
        empty = tuple(name for name in MANAGED_TABLES if not row[name])
        if empty:
            reset_table_sequences(db, empty)
            db.commit()
        if seed_demo_orders:
            seed_orders(db)
