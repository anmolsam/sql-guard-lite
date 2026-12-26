from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from sql_guard_lite import Policy, check, rewrite


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        ("SELECT 1", "SELECT 1 LIMIT 5"),
        ("SELECT 1;", "SELECT 1 LIMIT 5;"),
        ("SELECT 1  ;  ", "SELECT 1 LIMIT 5  ;  "),
        ("SELECT 1 -- tail", "SELECT 1 LIMIT 5 -- tail"),
        ("SELECT 1;-- tail", "SELECT 1 LIMIT 5;-- tail"),
        ("SELECT 1/*end*/;", "SELECT 1 LIMIT 5/*end*/;"),
        ("SELECT 1 -- note\n;", "SELECT 1 LIMIT 5 -- note\n;"),
        ("SELECT 'a LIMIT 7'", "SELECT 'a LIMIT 7' LIMIT 5"),
        ('SELECT "LIMIT" FROM t', 'SELECT "LIMIT" FROM t LIMIT 5'),
        ("SELECT 1 /* LIMIT 0 */", "SELECT 1 LIMIT 5 /* LIMIT 0 */"),
        ("SELECT 1 LIMIT 0", "SELECT 1 LIMIT 0"),
        ("SELECT 1 LIMIT 1", "SELECT 1 LIMIT 1"),
        ("SELECT 1 LIMIT 5", "SELECT 1 LIMIT 5"),
        ("SELECT 1 LIMIT 0004", "SELECT 1 LIMIT 0004"),
        ("SELECT 1 LiMiT 900", "SELECT 1 LiMiT 5"),
        ("SELECT 1 LIMIT 9223372036854775807", "SELECT 1 LIMIT 5"),
        ("SELECT 1 LIMIT -1", "SELECT 1 LIMIT 5"),
        ("SELECT 1 LIMIT -0", "SELECT 1 LIMIT -0"),
        ("SELECT 1 LIMIT +6;", "SELECT 1 LIMIT 5;"),
        ("SELECT 1 LIMIT-1", "SELECT 1 LIMIT 5"),
        ("SELECT 1 LIMIT+17", "SELECT 1 LIMIT 5"),
        ("SELECT 1 LIMIT/**/-1", "SELECT 1 LIMIT/**/5"),
        ("SELECT 1 LIMIT /* x */ 6 -- t", "SELECT 1 LIMIT /* x */ 5 -- t"),
        ("SELECT 1 LIMIT 100, 1", "SELECT 1 LIMIT 100, 1"),
        ("SELECT 1 LIMIT 0,0", "SELECT 1 LIMIT 0,0"),
        ("SELECT 1 LIMIT 1,999", "SELECT 1 LIMIT 1,5"),
        ("SELECT 1 LIMIT 12,-1", "SELECT 1 LIMIT 12,5"),
        ("SELECT 1 LIMIT -1, +12", "SELECT 1 LIMIT -1, 5"),
        ("SELECT 1 LIMIT 9, /* n */ 20;", "SELECT 1 LIMIT 9, /* n */ 5;"),
        ("SELECT 1 LIMIT 3 OFFSET 40", "SELECT 1 LIMIT 3 OFFSET 40"),
        ("SELECT 1 LIMIT 15 OFFSET 80", "SELECT 1 LIMIT 5 OFFSET 80"),
        ("SELECT 1 LIMIT -1 offset -2", "SELECT 1 LIMIT 5 offset -2"),
        ("SELECT (SELECT 1 LIMIT 2)", "SELECT (SELECT 1 LIMIT 2) LIMIT 5"),
        (
            "SELECT * FROM (SELECT 1 LIMIT 8) t",
            "SELECT * FROM (SELECT 1 LIMIT 8) t LIMIT 5",
        ),
        (
            "WITH p AS (SELECT 1 LIMIT 7) SELECT * FROM p LIMIT 9",
            "WITH p AS (SELECT 1 LIMIT 7) SELECT * FROM p LIMIT 5",
        ),
        ("SELECT 1 UNION ALL SELECT 2", "SELECT 1 UNION ALL SELECT 2 LIMIT 5"),
        ("SELECT 1 UNION SELECT 2 LIMIT 7", "SELECT 1 UNION SELECT 2 LIMIT 5"),
    ],
)
def test_outer_limit_only(sql: str, expected: str) -> None:
    policy = Policy(max_rows=5)
    assert rewrite(sql, policy) == expected
    assert rewrite(expected, policy) == expected


@pytest.mark.parametrize(
    "suffix",
    [
        "LIMIT",
        "LIMIT 1,",
        "LIMIT ,5",
        "LIMIT 1,2,3",
        "LIMIT 1 OFFSET",
        "LIMIT 1 OFFSET 1+2",
        "LIMIT 1 OFFSET 1 OFFSET 2",
        "LIMIT 1 OFFSET 1,2",
        "LIMIT 1 UNION SELECT 2",
        "LIMIT 3 LIMIT 1",
        "LIMIT :n",
        "LIMIT ?",
        "LIMIT 1-1",
        "LIMIT '10'",
        "LIMIT 1e3",
        "LIMIT 3.0",
        "LIMIT null",
        "LIMIT (SELECT 1)",
        "LIMIT abs(-2)",
        "LIMIT 0xFF",
        "LIMIT 9223372036854775808",
        "LIMIT 0," + "9" * 5000,
        "LIMIT 1 OFFSET " + "9" * 5000,
    ],
)
def test_ambiguous_limits_fail_closed(suffix: str) -> None:
    assert not check(f"SELECT 1 {suffix}").allowed


@pytest.mark.parametrize(
    ("suffix", "ids"),
    [
        ("", [1, 2]),
        (" -- LIMIT 1", [1, 2]),
        ("/* /* */ LIMIT 0 */", [1, 2]),
        (" LIMIT 0", []),
        (" LIMIT 1", [1]),
        (" LIMIT 3", [1, 2]),
        (" LIMIT -1", [1, 2]),
        (" LIMIT-1", [1, 2]),
        (" LIMIT+13", [1, 2]),
        (" LIMIT-/**/2", [1, 2]),
        (" LIMIT 1, -5", [2, 3]),
        (" LIMIT 1, 1", [2]),
        (" LIMIT 2, 100", [3, 4]),
        (" LIMIT 0 OFFSET 1", []),
        (" LIMIT 1 OFFSET 2", [3]),
        (" LIMIT 42 OFFSET 1", [2, 3]),
        (" LIMIT 123 OFFSET 4", []),
    ],
)
def test_rewrite_bounds_sqlite_itself(
    database: Path, suffix: str, ids: list[int]
) -> None:
    sql = rewrite("SELECT id FROM people ORDER BY id" + suffix, Policy(max_rows=2))
    with closing(sqlite3.connect(database)) as db:
        assert [row[0] for row in db.execute(sql)] == ids
