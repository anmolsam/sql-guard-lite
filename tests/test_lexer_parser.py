from __future__ import annotations

import pytest

from sql_guard_lite.lexer import MAX_SQL_BYTES, SQLSyntaxError, TokenKind, tokenize
from sql_guard_lite.parser import parse


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("'it''s'", TokenKind.STRING, "it's"),
        ("''''", TokenKind.STRING, "'"),
        ("'a;--b/* c */'", TokenKind.STRING, "a;--b/* c */"),
        ("'a\nb'", TokenKind.STRING, "a\nb"),
        (r"'a\b\n'", TokenKind.STRING, r"a\b\n"),
        (r"'abc\'", TokenKind.STRING, "abc\\"),
        ('"a""b"', TokenKind.IDENTIFIER, 'a"b'),
        ("`a``b`", TokenKind.IDENTIFIER, "a`b"),
        ("[drop table t;]", TokenKind.IDENTIFIER, "drop table t;"),
        ("[a.b]", TokenKind.IDENTIFIER, "a.b"),
        ('"select"', TokenKind.IDENTIFIER, "select"),
        ("x'00fF'", TokenKind.BLOB, "x'00fF'"),
        ("X''", TokenKind.BLOB, "X''"),
        ("42", TokenKind.NUMBER, "42"),
        ("0x1f", TokenKind.NUMBER, "0x1f"),
        (".25E-3", TokenKind.NUMBER, ".25E-3"),
        ("10.", TokenKind.NUMBER, "10."),
        ("->>", TokenKind.SYMBOL, "->>"),
        ("!=", TokenKind.SYMBOL, "!="),
        ("||", TokenKind.SYMBOL, "||"),
    ],
)
def test_opaque_tokens(text: str, kind: TokenKind, value: str) -> None:
    sql = f" /* prefix */ {text} -- suffix"
    (token,) = tokenize(sql)
    assert token.kind == kind
    assert token.value == value
    assert token.text == sql[token.start : token.end] == text
    assert token.keyword == ""


def test_words_case_and_offsets() -> None:
    sql = "\ufeffsElEcT/*outer /* nested */ done*/ café, _v$1 -- hidden\nFrOm t"
    tokens = tokenize(sql)
    assert [t.keyword for t in tokens] == ["SELECT", "", "", "_V$1", "FROM", "T"]
    assert [t.text for t in tokens] == ["sElEcT", "café", ",", "_v$1", "FrOm", "t"]
    assert all(t.text == sql[t.start : t.end] for t in tokens)


def test_nested_comment_is_masked_for_sqlite() -> None:
    sql = "SELECT /* /* */ ; DELETE FROM t; -- */ 1 /* regular */;"
    parsed = parse(sql)
    assert len(parsed.sql) == len(sql)
    assert "DELETE" not in parsed.sql
    assert parsed.sql.endswith("1 /* regular */;")
    assert sql[parsed.end :] == " /* regular */;"


def test_nested_comments_are_iterative() -> None:
    sql = "SELECT " + "/*" * 5000 + "*/" * 5000 + " 12"
    assert [t.text for t in tokenize(sql)] == ["SELECT", "12"]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'abc",
        'SELECT "abc',
        "SELECT [abc",
        "SELECT `abc",
        "SELECT 1 /*",
        "SELECT 1 /* /* */",
        "SELECT X'aaa'",
        "SELECT x'zz'",
        "SELECT x'12",
        "SELECT 1 \x00",
        "SELECT \ud800",
        "SELECT 1 \ufeff",
        "SELECT ?",
        "SELECT :arg",
        "SELECT @arg",
        "SELECT $arg",
        "SELECT " + "1" * MAX_SQL_BYTES,
        "SELECT '" + "界" * (MAX_SQL_BYTES // 2) + "'",
    ],
)
def test_invalid_lexemes(sql: str) -> None:
    with pytest.raises(SQLSyntaxError):
        tokenize(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "",
        "    -- nothing",
        "/* only */",
        ";",
        "; SELECT 1",
        "SELECT 1;;",
        "SELECT (1;)",
        "SELECT (1",
        "SELECT 1)",
        "SELECT " + "(" * 65 + "1" + ")" * 65,
        "SELECT",
        "SELECT DISTINCT FROM t",
        "SELECT 1 FROM",
        "SELECT * FROM ()",
        "SELECT 1 FROM t JOIN",
        "SELECT 1 FROM t JOIN y ON",
        "SELECT 1 FROM t JOIN y USING id",
        "SELECT 1 FROM t AS",
        "SELECT 1 FROM main.",
        "SELECT 1 UNION",
        "SELECT 1 UNION DISTINCT SELECT 2",
        "SELECT 1 EXCEPT VALUES (1)",
        "WITH t AS SELECT 1 SELECT * FROM t",
        "WITH t AS () SELECT 1",
        "WITH t AS (SELECT 1) SELECT",
        "WITH t AS (SELECT 1), T AS (SELECT 2) SELECT * FROM t",
        "WITH t() AS (SELECT 1) SELECT * FROM t",
        "WITH t(x y) AS (SELECT 1) SELECT * FROM t",
        "EXPLAIN SELECT 1",
        "EXPLAIN QUERY SELECT 1",
        "VALUES (1), (2)",
    ],
)
def test_invalid_structures(sql: str) -> None:
    with pytest.raises(SQLSyntaxError):
        parse(sql)


def test_query_tree_and_compound_operators() -> None:
    sql = """
    WITH active(id) AS MATERIALIZED (SELECT id FROM main.people),
         totals AS NOT MATERIALIZED (
            SELECT person, sum(total) AS cost FROM orders GROUP BY person
         )
    SELECT a.id FROM active a LEFT JOIN totals t ON t.person = a.id
    WHERE a.id IN (SELECT id FROM permitted WHERE id > (SELECT min(id) FROM limits))
    UNION ALL SELECT id FROM other
    INTERSECT SELECT 1 EXCEPT SELECT 2 UNION SELECT 3
    LIMIT 2, 10;
    """
    query = parse(sql).query
    assert query.tables == {"other"}
    assert query.columns == {"id", "person"}
    assert query.joins == 1
    assert query.operators == ["UNION ALL", "INTERSECT", "EXCEPT", "UNION"]
    assert query.ctes["active"].tables == {"people"}
    assert query.ctes["totals"].functions == {"sum"}
    assert query.ctes["totals"].columns == {"person", "total"}
    assert [depth for depth, _ in query.walk()] == [0, 1, 1, 1, 2]
    assert query.subqueries[0].subqueries[0].tables == {"limits"}
    assert query.limit and query.limit.count == 10 and query.limit.offset == 2
    assert sql[query.limit.start : query.limit.end] == "10"


def test_recursive_cte_and_scoped_forward_reference() -> None:
    query = parse(
        "WITH RECURSIVE a AS (SELECT x FROM b), "
        "b(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM b WHERE x<5) SELECT x FROM a"
    ).query
    assert all(not part.tables for _, part in query.walk())
    assert query.ctes["b"].operators == ["UNION ALL"]


def test_quoted_names_that_look_like_syntax() -> None:
    query = parse(
        'SELECT "limit", [from], `union`, "p"."delete" FROM "select" AS p'
    ).query
    assert query.tables == {"select"}
    assert query.columns == {"limit", "from", "union", "delete"}
    assert query.limit is None
    assert not query.operators


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 FROM 123",
        "SELECT 1 FROM t AS ''",
        "WITH p (SELECT 1) SELECT * FROM p",
        "WITH p AS (SELECT 1), q (id) (SELECT 2) SELECT * FROM p",
        "SELECT 1 FROM people INDEXED BY",
        "SELECT 1 FROM people FOR SHARE",
    ],
)
def test_malformed_sources_and_cte_names(sql: str) -> None:
    with pytest.raises(SQLSyntaxError):
        parse(sql)
