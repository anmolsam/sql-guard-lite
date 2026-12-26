from __future__ import annotations

import pytest

from sql_guard_lite import Policy, PolicyViolation, check, rewrite


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM t",
        "DrOp TaBlE t",
        "ALTER TABLE t DROP COLUMN a",
        "CREATE TABLE t(x)",
        "CREATE TEMP TABLE t AS SELECT 1",
        "CREATE TRIGGER r AFTER INSERT ON t BEGIN SELECT 1; END",
        "CREATE INDEX idx ON t (x)",
        "CREATE VIEW v AS SELECT * FROM t",
        "CREATE VIRTUAL TABLE f USING fts5(x)",
        "TRIGGER t",
        "ANALYZE",
        "REINDEX x",
        "VACUUM",
        "VACUUM INTO 'copy.sqlite'",
        "UPDATE t SET x=1",
        "INSERT INTO t VALUES(1)",
        "INSERT OR REPLACE INTO t SELECT 1",
        "REPLACE INTO t VALUES(2)",
        "TRUNCATE TABLE t",
        "MERGE INTO t USING s",
        "GRANT SELECT ON t TO user",
        "REVOKE SELECT ON t FROM user",
        "BEGIN IMMEDIATE",
        "END TRANSACTION",
        "COMMIT",
        "ROLLBACK TO point",
        "SAVEPOINT point",
        "RELEASE point",
        "ATTACH DATABASE 'other.db' AS other",
        "ATTACH ':memory:' AS aux",
        "DETACH DATABASE aux",
        "PRAGMA main.schema_version",
        "PRAGMA query_only=OFF",
        "PRAGMA writable_schema=ON",
        "PRAGMA/**/journal_mode=WAL",
        "EXPLAIN QUERY PLAN DELETE FROM t",
        "EXPLAIN QUERY PLAN PRAGMA database_list",
        "EXPLAIN ANALYZE SELECT * FROM t",
        "SELECT * INTO copy FROM t",
        "SELECT data INTO OUTFILE 'data.csv' FROM t",
        "SELECT * FROM t FOR UPDATE",
        "SELECT a, (UPDATE t SET b=1) FROM t",
        "SELECT 1 UNION ALL INSERT INTO x VALUES (1)",
        "SELECT 1; DROP TABLE x",
        "SELECT 1;SELECT 2",
        "SELECT 1; /* fine */ ;",
        "SELECT ';';-- done\nDELETE FROM t",
        "SELECT '\\'; DELETE FROM t; --'",
        "SELECT 1 /* normal */; /* second */ ATTACH 'audit.db' AS aux",
        "SELECT 1; /* nested /* drop */ ok */ SELECT 2",
        "SELECT 1 -- text\n; DROP TABLE t",
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        "WITH x AS (SELECT 1), y AS (UPDATE t SET id=5) SELECT * FROM x",
        "WITH RECURSIVE x AS (INSERT INTO t SELECT 1) SELECT 2",
        "WITH x AS (SELECT 1) DELETE FROM t",
        "WITH x AS (SELECT 1) REPLACE INTO t VALUES (1)",
        "WITH x AS (SELECT 1) UPDATE t SET id=2",
        "WITH x AS (WITH y AS (DROP TABLE t) SELECT 1) SELECT 1",
        "SELECT * FROM (WITH bad AS (DELETE FROM t) SELECT * FROM bad)",
        "DR/**/OP TABLE x",
        "SELECT DR/**/OP FROM t",
        "SELECT d/**/r/**/O/**/p FROM t",
        "SELECT 1 U/* a /* b */ c */PDATE t",
        "SELECT 1 UN/**/ION SELECT 2",
        "SELECT * FR/**/OM t",
        "SELECT 1 LIM/**/IT 999999",
        "SELECT * FROM (SE/**/LECT 1)",
        "SELECT 1 AT/**/TACH DATABASE 'other.db' AS other",
        "SELECT 1 PR/**/AGMA query_only = 0",
        "SELECT load_extension('anything')",
        "SELECT \"LOAD_EXTENSION\" /* comment */ ('x')",
        "SELECT [load_extension]('x')",
        "SELECT `load_extension`('x')",
        "SELECT load_/**/extension('x')",
        "SELECT eval('delete from t')",
        "SELECT writefile('path', 'text')",
        "SELECT readfile('path')",
        "SELECT sqlite_log(1, 'text')",
        "SELECT fts3_tokenizer('abc')",
        "SELECT arbitrary_user_function()",
        "SELECT 1 WHERE EXISTS (SELECT load_extension('x'))",
        "WITH t AS (SELECT writefile('a', 'b')) SELECT 1",
        "SELECT * FROM pragma_database_list",
        "SELECT * FROM main.PRAGMA_table_info('people')",
        "SELECT * FROM [pragma_query_only]",
        "SELECT * FROM sqlite_dbpage",
        "SELECT * FROM temp.foo",
        "SELECT * FROM other.foo",
        "SELECT 1 WHERE 1 IN private",
        "SELECT 1 WHERE 1 NOT IN main.private",
    ],
)
def test_adversarial_statements_are_denied(sql: str) -> None:
    policy = Policy(allow_explain=True)
    verdict = check(sql, policy)
    assert not verdict.allowed
    assert verdict.reasons
    assert verdict.rewritten_sql is None
    with pytest.raises(PolicyViolation):
        rewrite(sql, policy)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        " -- hello\n /* note */ SeLeCt\t1;-- end",
        "SELECT 'it''s fine; DROP TABLE x; --'",
        "SELECT 'ATTACH /* */ DATABASE -- DELETE FROM x'",
        "SELECT 'DR/**/OP', 'load_extension()', 'LIMIT 10000'",
        'SELECT "insert", "update", "delete" FROM "drop"',
        "SELECT [create], [alter], [begin], [commit] FROM [rollback]",
        "SELECT `select`, `pragma`, `set` FROM `vacuum`",
        'SELECT "a""drop" FROM "x""attach"',
        "SELECT /* -- /* nested */ ATTACH */ 1",
        "SELECT 1 -- DROP TABLE x;\r still in comment",
        "SELECT replace('a,b', ',', ';')",
        "SELECT name FROM t WHERE name LIKE '%delete%'",
        "SELECT 1 UNION ALL SELECT 2 INTERSECT SELECT 2 EXCEPT SELECT 3",
        "SELECT x, count(*) FROM (SELECT a AS x FROM t) GROUP BY x HAVING count(*)>1",
        "WITH r AS (SELECT 1) SELECT * FROM r",
        "WITH RECURSIVE r(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM r WHERE x<2) SELECT x FROM r",
        "SELECT row_number() OVER (ORDER BY id) AS n FROM t",
        "SELECT CASE WHEN id>2 THEN 'ok' ELSE 'skip' END FROM t",
        "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.id=t.id)",
        "SELECT 1 WHERE 1 IN (1, 2, 3)",
        "SELECT count(*) FILTER (WHERE total>3) FROM orders",
    ],
)
def test_legitimate_selects(sql: str) -> None:
    verdict = check(sql)
    assert verdict.allowed and not verdict.reasons
    assert verdict.rewritten_sql is not None
    assert rewrite(verdict.rewritten_sql) == verdict.rewritten_sql


def test_explain_is_explicitly_enabled() -> None:
    sql = "EXPLAIN /* query */ QUERY PLAN WITH t AS (SELECT 1) SELECT * FROM t"
    assert not check(sql).allowed
    assert rewrite(sql, Policy(allow_explain=True)) == sql + " LIMIT 100"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM private",
        "SELECT id FROM main.private",
        "SELECT id FROM 'private'",
        "SELECT id FROM [main].[Private]",
        "SELECT id FROM `private` AS people",
        'SELECT id FROM "private"',
        "SELECT id FROM (private)",
        "SELECT id FROM ((private p))",
        "SELECT id FROM people p, private q",
        "SELECT id FROM people p JOIN private q USING (id)",
        "SELECT id FROM people p LEFT JOIN (private AS q) ON p.id=q.id",
        "SELECT id FROM people p CROSS JOIN (SELECT id FROM private) q",
        "SELECT (SELECT id FROM private) AS id FROM people",
        "SELECT id FROM people WHERE EXISTS (SELECT id FROM private)",
        "SELECT id FROM people WHERE id IN (SELECT id FROM private)",
        "SELECT id FROM people ORDER BY (SELECT count(*) FROM private)",
        "SELECT id FROM people UNION SELECT id FROM private",
        "SELECT id FROM people INTERSECT SELECT id FROM private",
        "SELECT id FROM people EXCEPT SELECT id FROM private",
        "WITH t AS (SELECT id FROM private) SELECT id FROM people",
        "WITH private AS (SELECT id FROM people) SELECT id FROM main.private",
        "SELECT id FROM (WITH private AS (SELECT 1) SELECT 1) q, private",
        "SELECT id FROM people WHERE id IN (WITH private AS (SELECT 1) SELECT 1) UNION SELECT id FROM private",
        "SELECT id AS window FROM private",
    ],
)
def test_every_table_source_obeys_both_lists(sql: str) -> None:
    assert not check(sql, Policy(allowed_tables={"people"})).allowed
    assert not check(sql, Policy(denied_tables={"private"})).allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT email FROM people",
        'SELECT "Email" FROM people',
        "SELECT [phone] AS id FROM people",
        "SELECT `ssn` FROM people",
        "SELECT p.'email' FROM people p",
        "SELECT main.people.email FROM people",
        "SELECT trim(upper(p.email)) FROM people AS p",
        "SELECT id FROM people WHERE email IS NOT NULL",
        "SELECT id FROM people ORDER BY phone DESC",
        "SELECT id FROM people GROUP BY ssn",
        "SELECT count(DISTINCT email) FROM people",
        "SELECT id FROM people GROUP BY id HAVING max(ssn) IS NULL",
        "SELECT id FROM people a JOIN private b ON a.email=b.email",
        "SELECT id FROM people JOIN private USING (email)",
        "SELECT id FROM people JOIN private USING ('email')",
        "SELECT id FROM people NATURAL JOIN private",
        "SELECT id FROM people WHERE id IN (SELECT ssn FROM private)",
        "SELECT id FROM people UNION ALL SELECT phone FROM people",
        "WITH t AS (SELECT email AS id FROM people) SELECT id FROM t",
        "SELECT id, * FROM people",
        "SELECT p.* FROM people AS p",
        "SELECT DISTINCT * FROM people",
        "SELECT * FROM people",
        "SELECT count(*) FROM (SELECT * FROM people)",
        "SELECT row_number() OVER (PARTITION BY email ORDER BY id) FROM people",
        "SELECT CASE WHEN email='a' THEN id END FROM people",
    ],
)
def test_every_column_use_is_checked(sql: str) -> None:
    assert not check(sql, Policy(denied_columns={"email", "phone", "ssn"})).allowed
    assert not check(sql, Policy(allowed_columns={"id"})).allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT p.id, upper(p.name) AS label FROM main.people AS p",
        "SELECT id, 'email' AS alias FROM people -- phone",
        "SELECT count(*) AS total FROM people",
        "SELECT 2 * id FROM people",
        "SELECT id * id FROM people",
        "SELECT id * (id+1) FROM people",
        "SELECT cast(id AS text) FROM people",
        "SELECT id FROM people WHERE name IS NOT NULL ORDER BY id DESC",
        "SELECT p.id FROM people p INNER JOIN people q ON p.id=q.id",
        "WITH names AS (SELECT name FROM people) SELECT name FROM names",
        "SELECT name FROM (SELECT name FROM people) AS derived",
        "WITH private AS (SELECT id FROM people) SELECT id FROM private",
    ],
)
def test_restricted_policy_still_permits_safe_queries(sql: str) -> None:
    policy = Policy(allowed_tables=["people"], allowed_columns=["id", "name"])
    assert check(sql, policy).allowed


@pytest.mark.parametrize(
    ("sql", "joins"),
    [
        ("SELECT * FROM a, b", 1),
        ("SELECT * FROM a JOIN b ON 1 LEFT OUTER JOIN c ON 1", 2),
        ("SELECT * FROM a CROSS JOIN b, c AS x", 2),
        ("SELECT * FROM ((a JOIN b USING (id)) JOIN c USING (id))", 2),
        ("SELECT * FROM (SELECT * FROM a, b) AS ab, (SELECT * FROM c, d) AS cd", 3),
        ("WITH c AS (SELECT * FROM a JOIN b ON 1) SELECT * FROM c, d", 2),
        ("SELECT 1 FROM a, b UNION ALL SELECT 2 FROM c, d", 2),
    ],
)
def test_join_budget_is_global(sql: str, joins: int) -> None:
    assert check(sql, Policy(max_joins=joins)).allowed
    assert not check(sql, Policy(max_joins=joins - 1)).allowed


@pytest.mark.parametrize(
    ("sql", "depth"),
    [
        ("SELECT (SELECT 1)", 1),
        ("SELECT id FROM (SELECT id FROM people)", 1),
        ("WITH p AS (SELECT 1) SELECT * FROM p", 1),
        ("SELECT (SELECT (SELECT id FROM people))", 2),
        ("WITH p AS (SELECT * FROM (SELECT 1)) SELECT * FROM p", 2),
        ("SELECT 1 WHERE EXISTS (SELECT 1 WHERE 2 IN (SELECT (SELECT 2)))", 3),
    ],
)
def test_subquery_depth(sql: str, depth: int) -> None:
    assert check(sql, Policy(max_subquery_depth=depth)).allowed
    assert not check(sql, Policy(max_subquery_depth=depth - 1)).allowed


def test_parentheses_and_functions_are_not_subqueries_or_joins() -> None:
    assert check(
        "SELECT abs(((1+2))), 3, 4 FROM t", Policy(max_subquery_depth=0, max_joins=0)
    ).allowed


@pytest.mark.parametrize(
    "column",
    [
        "window",
        "row",
        "first",
        "last",
        "asc",
        "desc",
        "true",
        "filter",
        "by",
        "like",
        "end",
    ],
)
def test_contextual_keywords_can_be_real_columns(column: str) -> None:
    policy = Policy(denied_columns=[column])
    for sql in (
        f"SELECT {column} FROM people",
        f"SELECT people.{column} FROM people",
        f"SELECT id FROM people ORDER BY {column}",
        f"SELECT id FROM people WHERE {column} IS NOT NULL",
    ):
        assert not check(sql, policy).allowed


def test_window_alias_does_not_hide_comma_join() -> None:
    sql = "SELECT 1 FROM people window, private"
    assert not check(sql, Policy(allowed_tables=["people"])).allowed
    assert not check(sql, Policy(max_joins=0)).allowed


@pytest.mark.parametrize("operator", ["IS DISTINCT FROM", "IS NOT DISTINCT FROM"])
def test_distinct_from_operator_in_correlated_subquery(operator: str) -> None:
    policy = Policy(allowed_tables=["people"], allowed_columns=["id"])
    assert check(f"SELECT id {operator} 2 FROM people", policy).allowed
    assert check(f"SELECT id FROM people WHERE id {operator} NULL", policy).allowed
    sql = f"SELECT id FROM people WHERE EXISTS (SELECT 1 {operator} email)"
    assert not check(sql, Policy(denied_columns=["email"])).allowed
    assert not check(sql, Policy(allowed_columns=["id"])).allowed


def test_select_without_set_operator_is_rejected() -> None:
    assert not check("SELECT 1 SELECT 2").allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT DR /* text */ OP FROM t",
        "SELECT dR-- line\nOp FROM t",
        "SELECT 1 UP/**/ DATE t",
        "SELECT 1 DET /* /* inner */ outer */ ACH t",
        "SELECT d/**/e /* text */ l-- line\ne/**/t/**/e FROM t",
    ],
)
def test_whitespace_and_comments_cannot_disguise_split_keywords(sql: str) -> None:
    assert not check(sql).allowed


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT id FROM people NOT INDEXED",
        "SELECT id FROM people p INDEXED BY by_id",
        "SELECT id FROM main.people AS p INDEXED BY [by_id]",
    ],
)
def test_index_hints_do_not_hide_physical_table(sql: str) -> None:
    assert check(sql, Policy(allowed_tables=["people"])).allowed
    assert not check(sql, Policy(denied_tables=["people"])).allowed
