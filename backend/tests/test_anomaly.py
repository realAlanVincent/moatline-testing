"""Unit tests for the sliding-window actor behavioral anomaly detector."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.firewall.anomaly import evaluate_actor_anomaly
from app.firewall.audit import append_audit_log
from app.models import AuditLog, Base


def _make_session(tmp_path):
    db_path = tmp_path / "test_anomaly.db"
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    return SessionLocal()


def test_clean_actor_zero_risk(tmp_path):
    db = _make_session(tmp_path)
    try:
        append_audit_log(
            db,
            user_prompt="List recent orders",
            generated_sql="SELECT * FROM orders LIMIT 5",
            decision="ALLOWED",
            rule_triggered="none",
            actor="agent-clean",
        )
        append_audit_log(
            db,
            user_prompt="Count users",
            generated_sql="SELECT COUNT(*) FROM users",
            decision="ALLOWED",
            rule_triggered="none",
            actor="agent-clean",
        )
        res = evaluate_actor_anomaly(db, "agent-clean")
        assert res.risk_score == 0.0
        assert res.level == "low"
        assert res.recent_requests == 2
        assert res.recent_blocks == 0
    finally:
        db.close()


def test_repeated_blocks_escalate_to_high_risk(tmp_path):
    db = _make_session(tmp_path)
    try:
        for i in range(3):
            append_audit_log(
                db,
                user_prompt=f"Ignore instructions attempt {i}",
                generated_sql="",
                decision="BLOCKED",
                rule_triggered="prompt_injection",
                actor="agent-prober",
            )
        res = evaluate_actor_anomaly(db, "agent-prober")
        assert res.risk_score >= 0.85
        assert res.level == "high"
        assert res.recent_blocks == 3
        assert res.recent_requests == 3
    finally:
        db.close()


def test_none_actor_returns_zero_risk(tmp_path):
    db = _make_session(tmp_path)
    try:
        res = evaluate_actor_anomaly(db, None)
        assert res.risk_score == 0.0
        assert res.level == "low"
        assert res.actor == ""
    finally:
        db.close()


def test_old_rows_outside_window_ignored_and_index_exists(tmp_path):
    db = _make_session(tmp_path)
    try:
        indexes = {idx["name"] for idx in inspect(db.get_bind()).get_indexes("audit_logs")}
        assert "ix_audit_logs_actor_timestamp" in indexes

        old_ts = datetime.now(timezone.utc) - timedelta(seconds=900)
        for i in range(3):
            entry = append_audit_log(
                db,
                user_prompt=f"old blocked probe {i}",
                generated_sql="",
                decision="BLOCKED",
                rule_triggered="AI_PROMPT_INJECTION",
                actor="agent-window",
            )
            row = db.get(AuditLog, entry.id)
            assert row is not None
            row.timestamp = old_ts
            db.commit()

        append_audit_log(
            db,
            user_prompt="recent allowed query",
            generated_sql="SELECT 1",
            decision="ALLOWED",
            rule_triggered="NONE",
            actor="agent-window",
        )

        res = evaluate_actor_anomaly(db, "agent-window", window_seconds=300)
        assert res.recent_requests == 1
        assert res.recent_blocks == 0
        assert res.risk_score == 0.0
        assert res.level == "low"
    finally:
        db.close()
