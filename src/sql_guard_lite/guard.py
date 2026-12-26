"""Static policy checks and bounded LIMIT rewriting."""

from __future__ import annotations

from dataclasses import dataclass

from .lexer import SQLSyntaxError, fold
from .parser import Statement, parse
from .policy import Policy

# Both layers default to denying unknown functions, including extension entry
# points. Operators such as LIKE and -> also invoke functions inside SQLite.
_FUNCTIONS = frozenset(
    [
        "abs",
        "acos",
        "acosh",
        "asin",
        "asinh",
        "atan",
        "atan2",
        "atanh",
        "avg",
        "ceil",
        "ceiling",
        "char",
        "coalesce",
        "concat",
        "concat_ws",
        "cos",
        "cosh",
        "count",
        "cume_dist",
        "date",
        "datetime",
        "degrees",
        "dense_rank",
        "exp",
        "first_value",
        "floor",
        "format",
        "glob",
        "group_concat",
        "hex",
        "if",
        "ifnull",
        "iif",
        "instr",
        "julianday",
        "lag",
        "last_value",
        "lead",
        "length",
        "like",
        "likelihood",
        "likely",
        "ln",
        "log",
        "log10",
        "log2",
        "lower",
        "ltrim",
        "max",
        "median",
        "min",
        "mod",
        "nth_value",
        "ntile",
        "nullif",
        "octet_length",
        "percent_rank",
        "percentile",
        "percentile_cont",
        "percentile_disc",
        "pi",
        "pow",
        "power",
        "printf",
        "quote",
        "radians",
        "random",
        "randomblob",
        "rank",
        "replace",
        "round",
        "row_number",
        "rtrim",
        "sign",
        "sin",
        "sinh",
        "soundex",
        "sqrt",
        "strftime",
        "string_agg",
        "substr",
        "substring",
        "sum",
        "tan",
        "tanh",
        "time",
        "timediff",
        "total",
        "trim",
        "trunc",
        "typeof",
        "unhex",
        "unicode",
        "unistr",
        "unistr_quote",
        "unixepoch",
        "unlikely",
        "upper",
        "zeroblob",
        "current_date",
        "current_time",
        "current_timestamp",
        "sqlite_version",
        "->",
        "->>",
        "json",
        "json_array",
        "json_array_length",
        "json_array_insert",
        "json_error_position",
        "json_extract",
        "json_group_array",
        "json_group_object",
        "json_insert",
        "json_object",
        "json_patch",
        "json_pretty",
        "json_quote",
        "json_remove",
        "json_replace",
        "json_set",
        "json_type",
        "json_valid",
        "jsonb",
        "jsonb_array",
        "jsonb_array_insert",
        "jsonb_extract",
        "jsonb_group_array",
        "jsonb_group_object",
        "jsonb_insert",
        "jsonb_object",
        "jsonb_patch",
        "jsonb_remove",
        "jsonb_replace",
        "jsonb_set",
    ]
)


def permits_function(name: str) -> bool:
    return fold(name) in _FUNCTIONS


@dataclass(frozen=True, slots=True)
class Verdict:
    allowed: bool
    reasons: tuple[str, ...]
    rewritten_sql: str | None


class PolicyViolation(ValueError):
    """Raised by rewrite when a statement cannot be safely rewritten."""


def _bounded(statement: Statement, max_rows: int) -> str:
    sql = statement.sql
    limit = statement.query.limit
    if limit is None:
        pos = statement.end
        return f"{sql[:pos]} LIMIT {max_rows}{sql[pos:]}"
    if 0 <= limit.count <= max_rows:
        return sql
    # A sign may be the only separator in LIMIT-1 or LIMIT+500.
    separator = " " if sql[limit.start - 1].isalpha() else ""
    return f"{sql[: limit.start]}{separator}{max_rows}{sql[limit.end :]}"


def check(sql: str, policy: Policy | None = None) -> Verdict:
    """Check one statement. Only an allowed verdict carries executable SQL."""
    policy = policy or Policy()
    try:
        statement = parse(sql)
    except SQLSyntaxError as exc:
        return Verdict(False, (str(exc),), None)

    reasons: set[str] = set()
    if statement.explain and not policy.allow_explain:
        reasons.add("EXPLAIN QUERY PLAN is disabled")
    joins = 0
    for depth, query in statement.query.walk():
        joins += query.joins
        if depth > policy.max_subquery_depth:
            reasons.add("Subquery depth exceeds policy")
        if any(not policy.permits_table(name) for name in query.tables):
            reasons.add("Table access denied")
        if any(not policy.permits_column(name) for name in query.columns):
            reasons.add("Column access denied")
        if policy.restricts_columns:
            if query.wildcard:
                reasons.add("Wildcard projection requires unrestricted columns")
            if query.natural_join:
                reasons.add("NATURAL JOIN requires unrestricted columns")
        if not all(permits_function(name) for name in query.functions):
            reasons.add("Function is not allowed")
    if joins > policy.max_joins:
        reasons.add("Join count exceeds policy")
    if reasons:
        return Verdict(False, tuple(sorted(reasons)), None)
    return Verdict(True, (), _bounded(statement, policy.max_rows))


def rewrite(sql: str, policy: Policy | None = None) -> str:
    """Return bounded SQL or raise PolicyViolation on a denied statement."""
    verdict = check(sql, policy)
    if verdict.rewritten_sql is None:
        raise PolicyViolation(", ".join(verdict.reasons))
    return verdict.rewritten_sql
