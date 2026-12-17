"""Tests for the tamper-evident SHA-256 audit log chain starting from GENESIS.
Tests firewall/audit.py append serialization, chain verification, and exact tamper row detection."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.db import init_db, make_session_factory
from app.firewall.audit import GENESIS_HASH, append_audit_log, verify_chain
from app.models import AuditLog


def test_audit_chain_links_from_genesis_and_detects_tamper(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'audit.db'}")
    init_db(sf)

    with sf() as db:
        first = append_audit_log(
            db, user_prompt="show orders", generated_sql="SELECT * FROM orders LIMIT 10",
            decision="ALLOWED", rule_triggered="NONE",
        )
        second = append_audit_log(
            db, user_prompt="drop orders", generated_sql="DROP TABLE orders",
            decision="BLOCKED", rule_triggered="SQL_NON_SELECT_DROP",
        )
        assert first.prev_hash == GENESIS_HASH
        assert second.prev_hash == first.curr_hash

        ok = verify_chain(db)
        assert ok.valid is True
        assert ok.broken_id is None
        assert ok.total_logs == 2

        # Directly mutate row #2 in DB without updating its hash
        row = db.get(AuditLog, second.id)
        row.decision = "ALLOWED"
        db.commit()

        broken = verify_chain(db)
        assert broken.valid is False
        assert broken.broken_id == second.id
        assert broken.tampered_ids == [second.id]
        assert broken.total_logs == 2

        # Tampering row #1 as well must report both #1 and #2
        first_row = db.get(AuditLog, first.id)
        first_row.decision = "BLOCKED"
        db.commit()

        multi = verify_chain(db)
        assert multi.valid is False
        assert multi.broken_id == first.id
        assert multi.tampered_ids == [first.id, second.id]
        assert multi.total_logs == 2


def test_concurrent_appends_stay_linear(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'concurrent.db'}")
    init_db(sf)

    def write_one(idx: int) -> None:
        with sf() as db:
            append_audit_log(
                db, user_prompt=f"query {idx}", generated_sql=f"SELECT {idx}",
                decision="ALLOWED", rule_triggered="NONE",
            )

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(write_one, range(12)))

    with sf() as db:
        result = verify_chain(db)
        assert result.valid is True
        assert result.total_logs == 12


def test_tampering_risk_breakdown_breaks_audit_chain(tmp_path: Path):
    sf = make_session_factory(f"sqlite:///{tmp_path / 'breakdown_tamper.db'}")
    init_db(sf)

    with sf() as db:
        entry = append_audit_log(
            db,
            user_prompt="show orders",
            generated_sql="SELECT * FROM orders LIMIT 5",
            decision="ALLOWED",
            rule_triggered="NONE",
            risk_score=12,
            detection_layer="hybrid_ai",
            risk_breakdown='{"ml_combined": 0.12, "pii_risk": 0.0}',
        )
        assert verify_chain(db).valid is True

        row = db.get(AuditLog, entry.id)
        assert row is not None
        row.risk_breakdown = '{"ml_combined": 0.0, "pii_risk": 0.0}'
        db.commit()

        check = verify_chain(db)
        assert check.valid is False
        assert check.broken_id == entry.id
        assert check.tampered_ids == [entry.id]
