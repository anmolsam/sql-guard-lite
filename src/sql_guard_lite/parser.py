"""Structural SELECT parser. SQLite remains responsible for expression syntax."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from .lexer import SQLSyntaxError, Token, TokenKind, fold, scan

_FORBIDDEN = frozenset(
    [
        "ALTER",
        "ANALYZE",
        "ATTACH",
        "BEGIN",
        "CALL",
        "CHECKPOINT",
        "COMMIT",
        "COPY",
        "CREATE",
        "DELETE",
        "DETACH",
        "DO",
        "DROP",
        "EXEC",
        "EXECUTE",
        "EXPORT",
        "GRANT",
        "IMPORT",
        "INSERT",
        "INSTALL",
        "INTO",
        "LOAD",
        "LOCK",
        "MERGE",
        "OUTFILE",
        "PRAGMA",
        "REINDEX",
        "RELEASE",
        "REPLACE",
        "RESET",
        "RETURNING",
        "REVOKE",
        "ROLLBACK",
        "SAVEPOINT",
        "SET",
        "TRIGGER",
        "TRUNCATE",
        "UNLOAD",
        "UPDATE",
        "USE",
        "VACUUM",
    ]
)
_SET_OPS = {"UNION", "EXCEPT", "INTERSECT"}
_SPLITS = (
    _FORBIDDEN
    | _SET_OPS
    | {
        "SELECT",
        "WITH",
        "FROM",
        "JOIN",
        "LIMIT",
        "OFFSET",
        "EXPLAIN",
        "LOAD_EXTENSION",
    }
)
_JOIN_PREFIX = {"NATURAL", "LEFT", "RIGHT", "FULL", "INNER", "CROSS", "OUTER"}
_CLAUSES = {"WHERE", "GROUP", "HAVING", "ORDER"}
_SYNTAX = frozenset(
    [
        "ALL",
        "AND",
        "AS",
        "BETWEEN",
        "CASE",
        "CAST",
        "COLLATE",
        "CURRENT_DATE",
        "CURRENT_TIME",
        "CURRENT_TIMESTAMP",
        "DISTINCT",
        "ELSE",
        "ESCAPE",
        "EXISTS",
        "GROUP",
        "HAVING",
        "IN",
        "IS",
        "ISNULL",
        "NOT",
        "NOTHING",
        "NOTNULL",
        "NULL",
        "OR",
        "ORDER",
        "THEN",
        "WHEN",
        "WHERE",
    ]
)
_NAME_KINDS = {TokenKind.WORD, TokenKind.IDENTIFIER}
_QUERY_START = {"WITH", "SELECT", "VALUES"}


@dataclass(frozen=True, slots=True)
class Limit:
    """Span covers just the count, even for the LIMIT offset, count spelling."""

    count: int
    offset: int | None
    start: int
    end: int


@dataclass(slots=True)
class Query:
    """One query scope, with compound arms at the same depth."""

    tables: set[str] = field(default_factory=set)
    columns: set[str] = field(default_factory=set)
    functions: set[str] = field(default_factory=set)
    ctes: dict[str, Query] = field(default_factory=dict)
    subqueries: list[Query] = field(default_factory=list)
    operators: list[str] = field(default_factory=list)
    joins: int = 0
    wildcard: bool = False
    natural_join: bool = False
    limit: Limit | None = None

    def walk(self, depth: int = 0) -> Iterator[tuple[int, Query]]:
        yield depth, self
        for child in (*self.ctes.values(), *self.subqueries):
            yield from child.walk(depth + 1)


@dataclass(frozen=True, slots=True)
class Statement:
    sql: str
    query: Query
    explain: bool
    end: int


@dataclass(slots=True)
class _Group:
    items: list[_Node]
    start: int
    end: int
    keyword = ""
    text = "()"


_Node = Token | _Group
_Nodes = list[_Node]


def _word(items: _Nodes, index: int) -> str:
    return items[index].keyword if 0 <= index < len(items) else ""


def _name(node: _Node) -> str:
    # SQLite also accepts single-quoted names in identifier-only positions.
    if (
        isinstance(node, Token)
        and node.kind in _NAME_KINDS | {TokenKind.STRING}
        and node.value
    ):
        return fold(node.value)
    raise SQLSyntaxError("Expected an identifier")


def _names(group: _Group) -> list[str]:
    if len(group.items) % 2 == 0 or any(n.text != "," for n in group.items[1::2]):
        raise SQLSyntaxError("Expected a list of identifiers")
    return [_name(n) for n in group.items[::2]]


def _validate(sql: str, tokens: list[Token]) -> None:
    if tokens and tokens[-1].text == ";":
        tokens.pop()
    if not tokens:
        raise SQLSyntaxError("Empty statement")
    if any(t.text == ";" for t in tokens):
        raise SQLSyntaxError("Multiple statements are not allowed")

    for i, token in enumerate(tokens):
        word = token.keyword
        if not word:
            continue
        if word in _FORBIDDEN:
            if word == "REPLACE" and i + 1 < len(tokens) and tokens[i + 1].text == "(":
                continue
            raise SQLSyntaxError(f"Forbidden keyword: {word}")
        # Comments are separators, not a license to reconstruct executable SQL.
        j = i
        while j and len(word) < 16:
            previous = tokens[j - 1]
            gap = sql[previous.end : tokens[j].start]
            if not previous.keyword or ("/*" not in gap and "--" not in gap):
                break
            word = previous.keyword + word
            if word in _SPLITS:
                raise SQLSyntaxError("Keyword split by a comment")
            j -= 1


def _group(tokens: list[Token]) -> _Nodes:
    root: _Nodes = []
    stack = [_Group(root, 0, 0)]
    for token in tokens:
        if token.text == "(":
            if len(stack) > 64:
                raise SQLSyntaxError("Parenthesis depth exceeds 64")
            group = _Group([], token.start, 0)
            stack[-1].items.append(group)
            stack.append(group)
        elif token.text == ")":
            if len(stack) == 1:
                raise SQLSyntaxError("Unmatched closing parenthesis")
            stack.pop().end = token.end
        else:
            stack[-1].items.append(token)
    if len(stack) != 1:
        raise SQLSyntaxError("Unclosed parenthesis")
    return root


def _integer(items: _Nodes, i: int) -> tuple[int, int]:
    sign = 1
    if i < len(items) and items[i].text in ("+", "-"):
        sign = -1 if items[i].text == "-" else 1
        i += 1
    if i >= len(items) or not items[i].text.isascii() or not items[i].text.isdecimal():
        raise SQLSyntaxError("LIMIT and OFFSET require decimal integer literals")
    digits = items[i].text.lstrip("0") or "0"
    if len(digits) > 19 or int(digits) > 2**63 - 1:
        raise SQLSyntaxError("LIMIT or OFFSET out of range")
    return sign * int(digits), i + 1


def _limit(items: _Nodes) -> Limit:
    count, i = _integer(items, 0)
    start, end = items[0].start, items[i - 1].end
    offset = None
    if i < len(items) and items[i].text == ",":
        offset = count
        count_start = i + 1
        count, i = _integer(items, count_start)
        start, end = items[count_start].start, items[i - 1].end
    elif _word(items, i) == "OFFSET":
        offset, i = _integer(items, i + 1)
    if i != len(items):
        raise SQLSyntaxError("Unsupported LIMIT expression")
    return Limit(count, offset, start, end)


def _with(
    items: _Nodes, query: Query, outer: frozenset[str]
) -> tuple[int, frozenset[str]]:
    i = 1 + int(_word(items, 1) == "RECURSIVE")
    bodies: dict[str, _Nodes] = {}
    while i < len(items):
        name = _name(items[i])
        if name in bodies:
            raise SQLSyntaxError("Duplicate CTE")
        i += 1
        if i < len(items) and isinstance(columns := items[i], _Group):
            _names(columns)
            i += 1
        if _word(items, i) != "AS":
            raise SQLSyntaxError("Expected AS in CTE")
        i += 1
        if _word(items, i) == "NOT" and _word(items, i + 1) == "MATERIALIZED":
            i += 2
        elif _word(items, i) == "MATERIALIZED":
            i += 1
        if i >= len(items) or not isinstance(body := items[i], _Group):
            raise SQLSyntaxError("Expected a parenthesized CTE body")
        bodies[name] = body.items
        i += 1
        if i >= len(items) or items[i].text != ",":
            break
        i += 1

    # CTEs may refer to themselves or to a later sibling. Their names must
    # never hide schema-qualified physical tables or escape the current scope.
    scope = outer.union(bodies)
    for name, contents in bodies.items():
        query.ctes[name] = _query(contents, scope)
    return i, scope


def _clause(items: _Nodes, i: int) -> bool:
    # WINDOW is also a legal column name or table alias in SQLite.
    return items[i].keyword in _CLAUSES or (
        items[i].keyword == "WINDOW"
        and _word(items, i + 2) == "AS"
        and i + 3 < len(items)
        and isinstance(items[i + 3], _Group)
    )


def _distinct_from(items: _Nodes, i: int) -> bool:
    return (
        _word(items, i) == "FROM"
        and _word(items, i - 1) == "DISTINCT"
        and (
            _word(items, i - 2) == "IS"
            or (_word(items, i - 2) == "NOT" and _word(items, i - 3) == "IS")
        )
    )


def _syntax(items: _Nodes, i: int) -> bool:
    word = items[i].keyword
    previous = _word(items, i - 1)
    if i and items[i - 1].text == ".":
        return False
    if word in _SYNTAX or _clause(items, i) or _distinct_from(items, i):
        return True
    if word == "BY":
        return previous in ("ORDER", "GROUP", "PARTITION")
    if word in ("FILTER", "OVER"):
        return i > 0 and isinstance(items[i - 1], _Group)
    if word == "PARTITION":
        return _word(items, i + 1) == "BY"
    if word in ("FIRST", "LAST"):
        return previous == "NULLS"
    if word in ("ASC", "DESC", "END", "LIKE", "GLOB", "MATCH", "REGEXP", "NULLS") and i:
        left = items[i - 1]
        return (
            isinstance(left, _Group)
            or (
                left.kind != TokenKind.SYMBOL
                and previous not in _SYNTAX | {"BY", "LIKE", "GLOB", "MATCH", "REGEXP"}
            )
            or previous in ("NULL", "END", "NOTNULL", "ISNULL")
        )
    return False


def _expression(items: _Nodes, query: Query, scope: frozenset[str]) -> None:
    for i, node in enumerate(items):
        previous = _word(items, i - 1)
        following = items[i + 1] if i + 1 < len(items) else None
        if isinstance(node, _Group):
            if _word(node.items, 0) in _QUERY_START:
                query.subqueries.append(_query(node.items, scope))
            elif not (
                i
                and isinstance(func := items[i - 1], Token)
                and fold(func.value) == "count"
                and len(node.items) == 1
                and node.items[0].text == "*"
            ):
                _expression(node.items, query, scope)
        elif node.text == "*":
            if (
                not i
                or items[i - 1].text in (",", ".")
                or previous in ("ALL", "DISTINCT")
            ):
                query.wildcard = True
        elif node.keyword == "IN" and not isinstance(following, _Group):
            raise SQLSyntaxError("IN requires a parenthesized expression or subquery")
        elif node.keyword == "SELECT" or (
            node.keyword == "FROM" and not _distinct_from(items, i)
        ):
            raise SQLSyntaxError("Unexpected SELECT or FROM in expression")
        elif node.kind in _NAME_KINDS or (
            node.kind == TokenKind.STRING and i and items[i - 1].text == "."
        ):
            if (following and following.text == ".") or previous in ("AS", "COLLATE"):
                continue
            if _syntax(items, i):
                continue
            if isinstance(following, _Group):
                query.functions.add(_name(node))
            else:
                query.columns.add(_name(node))


def _source(items: _Nodes, i: int, query: Query, scope: frozenset[str]) -> int:
    if i >= len(items):
        raise SQLSyntaxError("Missing FROM or JOIN source")
    node = items[i]
    i += 1
    if isinstance(node, _Group):
        if _word(node.items, 0) in _QUERY_START:
            query.subqueries.append(_query(node.items, scope))
        else:
            _sources(node.items, query, scope)
    else:
        table = _name(node)
        if i < len(items) and items[i].text == ".":
            if table != "main" or i + 1 >= len(items):
                raise SQLSyntaxError("Only the main database is allowed")
            table = _name(items[i + 1])
            query.tables.add(table)
            i += 2
        elif table not in scope:
            query.tables.add(table)
        if i < len(items) and isinstance(items[i], _Group):
            raise SQLSyntaxError("Table-valued functions are not allowed")

    if _word(items, i) == "AS":
        if i + 1 >= len(items):
            raise SQLSyntaxError("Missing table alias")
        _name(items[i + 1])
        i += 2
    elif (
        i < len(items)
        and items[i].text != ","
        and items[i].keyword
        not in (_JOIN_PREFIX | {"JOIN", "ON", "USING", "NOT", "INDEXED"})
    ):
        _name(items[i])
        i += 1
    if _word(items, i) == "NOT" and _word(items, i + 1) == "INDEXED":
        i += 2
    elif (
        _word(items, i) == "INDEXED"
        and _word(items, i + 1) == "BY"
        and i + 2 < len(items)
    ):
        _name(items[i + 2])
        i += 3
    return i


def _sources(items: _Nodes, query: Query, scope: frozenset[str]) -> None:
    i = _source(items, 0, query, scope)
    while i < len(items):
        if items[i].text != ",":
            while _word(items, i) in _JOIN_PREFIX:
                query.natural_join |= items[i].keyword == "NATURAL"
                i += 1
            if _word(items, i) != "JOIN":
                raise SQLSyntaxError("Unexpected token in FROM clause")
        query.joins += 1
        i = _source(items, i + 1, query, scope)
        if _word(items, i) == "USING":
            if i + 1 >= len(items) or not isinstance(names := items[i + 1], _Group):
                raise SQLSyntaxError("Expected columns after USING")
            query.columns.update(_names(names))
            i += 2
        elif _word(items, i) == "ON":
            i += 1
            start = i
            while (
                i < len(items)
                and items[i].text != ","
                and items[i].keyword not in _JOIN_PREFIX | {"JOIN"}
            ):
                i += 1
            if start == i:
                raise SQLSyntaxError("Missing JOIN condition")
            _expression(items[start:i], query, scope)


def _select(items: _Nodes, query: Query, scope: frozenset[str]) -> None:
    start = 1 + int(_word(items, 1) in ("ALL", "DISTINCT"))
    i = start
    while i < len(items) and not _clause(items, i):
        if items[i].keyword == "FROM" and not _distinct_from(items, i):
            break
        i += 1
    if start == i:
        raise SQLSyntaxError("Empty SELECT list")
    _expression(items[start:i], query, scope)
    if _word(items, i) == "FROM":
        i += 1
        start = i
        while i < len(items) and not _clause(items, i):
            i += 1
        _sources(items[start:i], query, scope)
    _expression(items[i:], query, scope)


def _query(items: _Nodes, scope: frozenset[str], *, top: bool = False) -> Query:
    query = Query()
    i = 0
    if _word(items, 0) == "WITH":
        i, scope = _with(items, query, scope)
    start = i
    while True:
        while i < len(items) and items[i].keyword not in _SET_OPS | {"LIMIT"}:
            i += 1
        arm = items[start:i]
        if _word(arm, 0) == "SELECT":
            _select(arm, query, scope)
        elif not top and _word(arm, 0) == "VALUES" and len(arm) > 1:
            _expression(arm[1:], query, scope)
        else:
            raise SQLSyntaxError("Only SELECT queries are allowed")

        if i == len(items):
            return query
        operator = items[i].keyword
        if operator == "LIMIT":
            query.limit = _limit(items[i + 1 :])
            return query
        i += 1
        if operator == "UNION" and _word(items, i) == "ALL":
            operator += " ALL"
            i += 1
        query.operators.append(operator)
        start = i


def parse(sql: str) -> Statement:
    tokens, executable = scan(sql)
    _validate(sql, tokens)
    items = _group(tokens)
    explain = _word(items, 0) == "EXPLAIN"
    if explain:
        if _word(items, 1) != "QUERY" or _word(items, 2) != "PLAN":
            raise SQLSyntaxError("Only EXPLAIN QUERY PLAN is supported")
        items = items[3:]
    return Statement(
        executable, _query(items, frozenset(), top=True), explain, tokens[-1].end
    )
