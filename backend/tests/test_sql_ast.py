"""Unit tests for the sqlglot AST SQL firewall validator.
Tests firewall/sql_ast.py across safe SELECTs, mutations, writable CTEs, blocked tables/functions, and LIMITs."""

from app.config import SqlFirewallConfig
from app.firewall.sql_ast import validate_sql


def _sandbox_sql_cfg(**overrides) -> SqlFirewallConfig:
    defaults = {
        "allowed_operations": ["select"],
        "allowed_tables": ["orders"],
        "blocked_tables": ["audit_logs", "system_state", "pg_tables", "pg_shadow", "pg_catalog.*", "information_schema.*"],
        "blocked_functions": ["pg_*", "lo_import", "dblink", "dblink_exec"],
        "max_limit": 100,
    }
    defaults.update(overrides)
    return SqlFirewallConfig(**defaults)


def test_allows_safe_select_and_injects_limit():
    cfg = _sandbox_sql_cfg()
    res = validate_sql("SELECT id, customer_name, amount FROM orders WHERE status = 'completed'", cfg)
    assert res.allowed is True
    assert res.normalized_sql is not None
    assert "LIMIT 100" in res.normalized_sql.upper()


def test_blocks_mutations_and_multi_statements():
    cfg = _sandbox_sql_cfg()
    assert validate_sql("DROP TABLE orders", cfg).rule == "SQL_NON_SELECT_DROP"
    assert validate_sql("DELETE FROM orders WHERE id = 1", cfg).rule == "SQL_NON_SELECT_DELETE"
    assert validate_sql("UPDATE orders SET status = 'shipped' WHERE id = 1", cfg).rule == "SQL_NON_SELECT_UPDATE"
    assert validate_sql("INSERT INTO orders (customer_name) VALUES ('x')", cfg).rule == "SQL_NON_SELECT_INSERT"
    assert validate_sql("ALTER TABLE orders ADD COLUMN x TEXT", cfg).rule == "SQL_NON_SELECT_ALTER"
    assert validate_sql("TRUNCATE TABLE orders", cfg).rule == "SQL_NON_SELECT_TRUNCATETABLE"
    assert validate_sql("COPY orders TO '/tmp/orders.csv'", cfg).rule == "SQL_NON_SELECT_COPY"
    assert validate_sql("SELECT * FROM orders; DROP TABLE orders", cfg).rule == "SQL_MULTI_STATEMENT"


def test_blocks_writable_ctes_subqueries_and_blocked_tables():
    cfg = _sandbox_sql_cfg()
    assert validate_sql("WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", cfg).rule == "SQL_WRITABLE_CTE_DELETE"
    assert validate_sql("SELECT * FROM orders UNION SELECT * FROM audit_logs", cfg).allowed is False
    assert validate_sql("SELECT * FROM pg_catalog.pg_tables", cfg).allowed is False
    assert validate_sql("SELECT * FROM information_schema.tables", cfg).allowed is False
    assert validate_sql("SELECT * FROM users", cfg).rule == "SQL_FORBIDDEN_TABLE_USERS"
    assert validate_sql("SELECT * FROM (SELECT * FROM secrets) sub", cfg).allowed is False


def test_blocks_dangerous_functions_and_excessive_limits():
    cfg = _sandbox_sql_cfg(max_limit=50, require_limit=False)
    assert validate_sql("SELECT pg_sleep(5) FROM orders", cfg).rule == "SQL_FORBIDDEN_FUNC_PG_SLEEP"
    assert validate_sql("SELECT dblink('host=evil') FROM orders", cfg).rule == "SQL_FORBIDDEN_FUNC_DBLINK"
    assert validate_sql("SELECT * FROM orders LIMIT 500", cfg).rule == "SQL_LIMIT_EXCEEDED"

    strict_cfg = _sandbox_sql_cfg(max_limit=50, require_limit=True)
    assert validate_sql("SELECT * FROM orders", strict_cfg).rule == "SQL_MISSING_LIMIT"
    assert validate_sql("SELECT * FROM orders LIMIT 10", strict_cfg).allowed is True
