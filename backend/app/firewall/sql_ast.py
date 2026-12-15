"""AST-based SQL firewall powered by sqlglot (allows safe SELECTs and blocks dangerous SQL).
Called by firewall/engine.py whenever a tool call invokes the sql_firewall validator."""

import re
from dataclasses import dataclass
from fnmatch import fnmatchcase

import sqlglot
from sqlglot import exp

from app.config import SqlFirewallConfig

_MUTATION_NODES = (
    exp.Delete, exp.Update, exp.Insert, exp.Drop, exp.Alter,
    exp.Create, exp.Merge, exp.TruncateTable, exp.Command, exp.Copy,
)
_OPERATION_MAP = (
    (exp.Query, "select"), (exp.Insert, "insert"), (exp.Update, "update"),
    (exp.Delete, "delete"), (exp.Merge, "merge"), (exp.Create, "create"),
    (exp.Alter, "alter"), (exp.Drop, "drop"), (exp.TruncateTable, "truncate"),
)


@dataclass(frozen=True)
class SqlResult:
    """Outcome of AST SQL firewall validation."""

    allowed: bool
    rule: str | None = None
    reason: str = ""
    normalized_sql: str | None = None


def _deny(rule: str, reason: str) -> SqlResult:
    return SqlResult(allowed=False, rule=rule, reason=reason)


def _op_name(node: exp.Expression) -> str | None:
    return next((label for cls, label in _OPERATION_MAP if isinstance(node, cls)), None)


def _matches_any(candidates: list[str], patterns: list[str]) -> bool:
    return any(cand and fnmatchcase(cand, pat) for pat in patterns for cand in candidates)


def _check_operations(ast: exp.Expression, cfg: SqlFirewallConfig) -> SqlResult | None:
    # Step 2a: Ensure top-level statement operation is allowlisted (e.g. select only).
    op = _op_name(ast)
    if op is None or op not in cfg.allowed_operations:
        node_name = type(ast).__name__.upper()
        prefix = "SQL_NON_SELECT" if cfg.allowed_operations == ["select"] else "SQL_FORBIDDEN_OPERATION"
        return _deny(f"{prefix}_{node_name}", f"SQL operation '{type(ast).__name__}' is not allowed")

    for sel in ast.find_all(exp.Select):
        if sel.args.get("into") is not None:
            return _deny("SQL_SELECT_INTO_FORBIDDEN", "SELECT INTO statements are forbidden")

    # Step 2b: Walk child nodes to catch writable CTEs (e.g. WITH d AS (DELETE...)) and nested writes.
    for node in ast.walk():
        if node is ast or not isinstance(node, _MUTATION_NODES):
            continue
        node_name = type(node).__name__.upper()
        if not cfg.allow_writable_cte and node.find_ancestor(exp.CTE) is not None:
            return _deny(f"SQL_WRITABLE_CTE_{node_name}", f"Writable CTE '{type(node).__name__}' is forbidden")
        nested_op = _op_name(node)
        if nested_op is None or nested_op not in cfg.allowed_operations:
            return _deny(f"SQL_FORBIDDEN_NODE_{node_name}", f"Nested SQL node '{type(node).__name__}' is forbidden")
    return None


def _check_functions(ast: exp.Expression, cfg: SqlFirewallConfig) -> SqlResult | None:
    # Step 3: Reject dangerous SQL functions such as pg_sleep(), dblink(), lo_import().
    for node in ast.find_all(exp.Func):
        name = (node.name if isinstance(node, exp.Anonymous) else node.sql_name() or "").strip().lower()
        if not name:
            name = node.sql(dialect=cfg.dialect).split("(", 1)[0].strip().lower()
        if _matches_any([name], cfg.blocked_functions):
            return _deny(f"SQL_FORBIDDEN_FUNC_{name.upper()}", f"SQL function '{name}' is blocked by policy")
    return None


def _check_tables(ast: exp.Expression, cfg: SqlFirewallConfig) -> SqlResult | None:
    # Step 4: Check every referenced table against blocked_tables and allowed_tables (skipping CTE names).
    cte_names = {c.alias_or_name.strip().lower() for c in ast.find_all(exp.CTE) if c.alias_or_name}
    for tbl in ast.find_all(exp.Table):
        catalog, schema, name = (tbl.catalog or "").lower(), (tbl.db or "").lower(), (tbl.name or "").lower()
        if not catalog and not schema and name in cte_names:
            continue
        full_name = f"{schema}.{name}" if schema else name
        if catalog:
            return _deny(f"SQL_FORBIDDEN_CATALOG_{catalog.upper()}", f"SQL catalog '{catalog}' is forbidden")
        if _matches_any([name, full_name], cfg.blocked_tables):
            return _deny(f"SQL_BLOCKED_TABLE_{name.upper() or 'UNKNOWN'}", f"Table '{full_name}' is blocked by policy")
        if schema and schema not in cfg.allowed_schemas:
            return _deny(f"SQL_FORBIDDEN_SCHEMA_{schema.upper()}", f"Schema '{schema}' is not allowlisted")
        if not any(fnmatchcase(full_name if "." in pat else name, pat) for pat in cfg.allowed_tables):
            return _deny(f"SQL_FORBIDDEN_TABLE_{name.upper() or 'UNKNOWN'}", f"Table '{full_name}' is not in allowed_tables")
    return None


def _check_and_apply_limit(ast: exp.Expression, cfg: SqlFirewallConfig) -> tuple[SqlResult | None, exp.Expression]:
    # Step 5: Enforce max_limit on LIMIT/FETCH clauses and add a default LIMIT if omitted.
    if not isinstance(ast, exp.Query) or cfg.max_limit is None:
        return None, ast
    for node in ast.find_all(exp.Limit, exp.Fetch):
        expr = node.expression if isinstance(node, exp.Limit) else node.args.get("count")
        raw = str(expr.this).strip() if isinstance(expr, exp.Literal) and not expr.is_string else ""
        if not raw.isdigit() or int(raw) > cfg.max_limit:
            return _deny("SQL_LIMIT_EXCEEDED", f"Query LIMIT exceeds max_limit ({cfg.max_limit})"), ast
    if ast.args.get("limit") is None:
        if cfg.require_limit:
            return _deny("SQL_MISSING_LIMIT", f"Query must include LIMIT <= {cfg.max_limit}"), ast
        ast = ast.limit(cfg.max_limit)
    return None, ast


def validate_sql(sql: str, config: SqlFirewallConfig | None = None) -> SqlResult:
    """Parse SQL into an AST and run Steps 1-5 to allow or block it."""
    cfg = config or SqlFirewallConfig()
    if not cfg.enabled:
        return SqlResult(allowed=True, reason="SQL firewall disabled", normalized_sql=sql)
    if not sql or not sql.strip():
        return _deny("SQL_EMPTY", "SQL query is empty")

    # Step 1: Parse SQL into an AST and block stacked multi-statement payloads.
    try:
        statements = [s for s in sqlglot.parse(sql, read=cfg.dialect) if s is not None]
    except sqlglot.errors.ParseError as exc:
        clean_err = re.sub(r"\x1b\[[0-9;]*m", "", str(exc))
        return _deny("SQL_PARSE_ERROR", f"SQL syntax error ({cfg.dialect}): {clean_err}")
    if not statements:
        return _deny("SQL_EMPTY", "SQL query contains no executable statements")
    if not cfg.allow_multi_statement and len(statements) != 1:
        return _deny("SQL_MULTI_STATEMENT", "Multiple SQL statements are not allowed")

    normalized: list[str] = []
    for stmt in statements:
        for err in (_check_operations(stmt, cfg), _check_functions(stmt, cfg), _check_tables(stmt, cfg)):
            if err is not None:
                return err
        limit_err, safe_stmt = _check_and_apply_limit(stmt, cfg)
        if limit_err is not None:
            return limit_err
        normalized.append(safe_stmt.sql(dialect=cfg.dialect))

    return SqlResult(allowed=True, reason="Allowed", normalized_sql="; ".join(normalized))
