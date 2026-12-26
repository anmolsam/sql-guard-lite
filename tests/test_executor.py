from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from sql_guard_lite import Policy, SQLiteExecutor, Verdict, check


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("SELECT id FROM people ORDER BY id", ((1,), (2,))),
        ("SELECT id FROM people ORDER BY id LIMIT 1", ((1,),)),
        ("SELECT id FROM people ORDER BY id LIMIT 0", ()),
        ("SELECT id FROM people ORDER BY id LIMIT 1,10", ((2,), (3,))),
        ("SELECT id FROM people ORDER BY id LIMIT 3 OFFSET 2", ((3,), (4,))),
        ("SELECT count(*) FROM people", ((4,),)),
        ("SELECT sum(total) FROM orders", ((20.5,),)),
        (
            "SELECT * FROM (SELECT 1 UNION ALL SELECT 2 UNION ALL SELECT 3)",
            ((1,), (2,)),
        ),
        ("SELECT 1 UNION SELECT 2 INTERSECT SELECT 2 EXCEPT SELECT 3", ((2,),)),
        ("WITH a(n) AS (SELECT 3 UNION ALL SELECT 4) SELECT n FROM a", ((3,), (4,))),
        (
            "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10) SELECT sum(x) FROM n",
            ((55,),),
        ),
        (
            "SELECT id FROM people WHERE id IN (SELECT person FROM orders) ORDER BY id",
            ((1,), (2,)),
        ),
        (
            "SELECT p.name, sum(o.total) FROM people p JOIN orders o ON p.id=o.person GROUP BY p.id ORDER BY p.id",
            (("Ada", 15.5), ("Bo", 5.0)),
        ),
        ('SELECT [delete], `a"b` FROM `drop`', (("one", "two"),)),
        ('SELECT "a""b" FROM "drop"', (("two",),)),
        (
            "SELECT 'it''s -- fine; DROP' /* /* inner */ ; DELETE FROM people */;",
            (("it's -- fine; DROP",),),
        ),
        ("SELECT id FROM people -- LIMIT 1", ((1,), (2,))),
        ("SELECT 'one' /* /* */ UNION ALL SELECT email FROM people */", (("one",),)),
        ("SELECT 'a\\', NULL, x'ABcd'", (("a\\", None, b"\xab\xcd"),)),
    ],
)
def test_sqlite_round_trip(
    database: Path, ledger: Path, query: str, expected: tuple[tuple[object, ...], ...]
) -> None:
    executor = SQLiteExecutor(database, ledger, Policy(max_rows=2))
    result = executor.run(query)
    assert result.allowed, result.reasons
    assert result.rows == expected
    assert result.row_count == len(expected)
    assert result.elapsed_ms >= 0
    assert result.columns
    assert result.as_dict()["allowed"]


def test_readonly_uri_and_connection_settings(
    database: Path, ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_connect = sqlite3.connect
    calls: list[tuple[str, bool]] = []
    statements: list[str] = []

    def observe(file: str, **kwargs: Any) -> sqlite3.Connection:
        db: sqlite3.Connection = raw_connect(file, **kwargs)
        calls.append((file, kwargs.get("uri", False)))
        if len(calls) == 1:
            db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", observe)
    before = database.read_bytes()
    result = SQLiteExecutor(database, ledger).run("SELECT id FROM people")
    assert result.allowed
    assert calls == [
        (database.resolve().as_uri() + "?mode=ro", True),
        (ledger.resolve().as_uri(), True),
    ]
    assert "PRAGMA query_only = ON" in statements
    assert "PRAGMA trusted_schema = OFF" in statements
    assert statements[-1] == "SELECT id FROM people LIMIT 100"
    assert database.read_bytes() == before


def test_special_uri_characters_are_part_of_filename(
    database: Path, ledger: Path
) -> None:
    new = database.with_name("data?mode=rwc&cache=shared%23#.db")
    database.rename(new)
    result = SQLiteExecutor(new, ledger).run("SELECT count(*) FROM people")
    assert result.rows == ((4,),)
    assert not (database.parent / "data").exists()


def test_missing_database_is_never_created(tmp_path: Path, ledger: Path) -> None:
    path = tmp_path / "missing.db"
    with pytest.raises(FileNotFoundError):
        SQLiteExecutor(path, ledger)
    assert not path.exists()
    assert not ledger.exists()


def test_live_source_is_read_afresh(database: Path, executor: SQLiteExecutor) -> None:
    assert executor.run("SELECT count(*) FROM people").rows == ((4,),)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("INSERT INTO people(id) VALUES(5)")
    assert executor.run("SELECT count(*) FROM people").rows == ((5,),)


def test_column_allowlist_and_denied_view(database: Path, ledger: Path) -> None:
    policy = Policy(allowed_columns=["name", "id", "label"])
    executor = SQLiteExecutor(database, ledger, policy)
    assert executor.run("SELECT p.id, upper(p.name) AS label FROM people p").allowed
    assert executor.run("SELECT count(*) FROM people").rows == ((4,),)
    assert not executor.run("SELECT * FROM people").allowed
    query = "SELECT label FROM contacts"
    assert check(query, policy).allowed
    result = executor.run(query)
    assert result.status == "denied"
    assert "authorizer" in result.reasons[0]
    assert not result.rows


@pytest.mark.parametrize(
    ("policy", "sql"),
    [
        (Policy(denied_columns=["email"]), "SELECT label FROM contacts"),
        (Policy(denied_tables=["private"]), "SELECT id FROM hidden"),
        (Policy(allowed_tables=["hidden"]), "SELECT id FROM hidden"),
        (Policy(denied_columns=["id"]), "SELECT rowid FROM people"),
    ],
)
def test_authorizer_checks_resolved_schema(
    database: Path, ledger: Path, policy: Policy, sql: str
) -> None:
    assert check(sql, policy).allowed
    result = SQLiteExecutor(database, ledger, policy).run(sql)
    assert result.status == "denied"
    assert "authorizer" in result.reasons[0]


def _unchecked(sql: str, policy: Policy) -> Verdict:
    return Verdict(True, (), sql)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE people SET id=100",
        "INSERT INTO people(id) VALUES (88)",
        "DELETE FROM people",
        "DROP TABLE people",
        "ALTER TABLE people ADD newcolumn TEXT",
        "CREATE TEMP TABLE tempdata(x)",
        "BEGIN",
        "SAVEPOINT point",
        "PRAGMA query_only = OFF",
        "PRAGMA writable_schema = ON",
        "PRAGMA database_list",
        "ATTACH DATABASE ':memory:' AS other",
        "DETACH DATABASE other",
        "SELECT load_extension('missing')",
        "SELECT \"load_extension\"('missing')",
        "SELECT email FROM people",
        "SELECT count(*) FROM private",
    ],
)
def test_authorizer_independently_rejects_unsafe_operations(
    database: Path, ledger: Path, sql: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sql_guard_lite.executor.check", _unchecked)
    policy = Policy(denied_columns=["email"], denied_tables=["private"])
    executor = SQLiteExecutor(database, ledger, policy)
    before = database.read_bytes()
    result = executor.run(sql)
    assert result.status == "denied"
    assert "authorizer" in result.reasons[0]
    assert database.read_bytes() == before
    assert executor.audit()[0]["verdict"] == "denied"


def test_authorizer_prevents_attaching_ledger(
    database: Path, ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = SQLiteExecutor(database, ledger)
    runner.run("SELECT 1")
    monkeypatch.setattr("sql_guard_lite.executor.check", _unchecked)
    query = f"ATTACH DATABASE '{ledger}' AS logs"
    assert runner.run(query).status == "denied"
    assert runner.run("SELECT * FROM logs.audit_log").status == "error"
    assert [e["verdict"] for e in runner.audit()] == ["error", "denied", "allowed"]


def test_fetch_caps_rows_even_without_rewrite(
    database: Path, ledger: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sql_guard_lite.executor.check", _unchecked)
    result = SQLiteExecutor(database, ledger, Policy(max_rows=1)).run(
        "SELECT id FROM people"
    )
    assert result.rows == ((1,),)
    assert result.truncated


@pytest.mark.parametrize(
    ("query", "budget", "rows", "size", "truncated"),
    [
        ("SELECT id FROM people", 4, 0, 0, True),
        ("SELECT id FROM people", 5, 1, 5, True),
        ("SELECT id FROM people", 9, 2, 9, True),
        ("SELECT id FROM people", 17, 4, 17, False),
        ("SELECT 'é'", 7, 0, 0, True),
        ("SELECT 'é'", 8, 1, 8, False),
        ("SELECT char(10)", 8, 1, 8, False),
        ("SELECT NULL", 7, 0, 0, True),
        ("SELECT zeroblob(4096)", 1024, 0, 0, True),
        ("SELECT x'AB'", 12, 0, 0, True),
        ("SELECT 1 WHERE 0", 1, 0, 0, False),
    ],
)
def test_utf8_json_row_budget(
    database: Path,
    ledger: Path,
    query: str,
    budget: int,
    rows: int,
    size: int,
    truncated: bool,
) -> None:
    runner = SQLiteExecutor(database, ledger, Policy(max_bytes=budget))
    result = runner.run(query)
    assert result.allowed
    assert result.row_count == rows
    assert result.byte_count == size <= budget
    if rows:
        wire = json.dumps(
            result.as_dict()["rows"], ensure_ascii=False, separators=(",", ":")
        )
        assert len(wire.encode("utf-8")) == result.byte_count
    assert result.truncated is truncated
    (entry,) = runner.audit()
    assert entry["row_count"] == rows
    assert entry["truncated"] == int(truncated)
    assert entry["byte_count"] == size


def test_blobs_and_nonfinite_numbers_use_valid_json(executor: SQLiteExecutor) -> None:
    result = executor.run("SELECT x'00Fe', 1e999, -1e999")
    assert result.rows[0][0] == b"\x00\xfe"
    payload = json.loads(json.dumps(result.as_dict(), allow_nan=False))
    assert payload["rows"] == [[{"hex": "00fe"}, {"float": "inf"}, {"float": "-inf"}]]


def test_progress_handler_interrupts_long_query_and_recovers(
    database: Path, ledger: Path
) -> None:
    sql = """WITH RECURSIVE n(x) AS (
        VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<10000000
    ) SELECT sum(x) FROM n"""
    runner = SQLiteExecutor(database, ledger, Policy(timeout_ms=20))
    result = runner.run(sql)
    assert result.status == "timeout"
    assert not result.rows
    assert result.elapsed_ms >= 20
    assert runner.audit()[0]["verdict"] == "timeout"
    assert runner.run("SELECT 1").rows == ((1,),)


def test_explain_also_obeys_fetch_cap(database: Path, ledger: Path) -> None:
    sql = "EXPLAIN QUERY PLAN SELECT id FROM people UNION ALL SELECT id FROM orders"
    assert SQLiteExecutor(database, ledger).run(sql).status == "denied"
    result = SQLiteExecutor(
        database, ledger, Policy(allow_explain=True, max_rows=1)
    ).run(sql)
    assert result.allowed
    assert result.row_count == 1
    assert "detail" in result.columns
    assert result.truncated


@pytest.mark.parametrize("sql", ["SELECT 1 WHERE 0", "SELECT 1 UNION ALL SELECT 2"])
def test_deadline_is_enforced_even_between_progress_callbacks(
    executor: SQLiteExecutor, monkeypatch: pytest.MonkeyPatch, sql: str
) -> None:
    class Clock:
        def __init__(self) -> None:
            self.steps = iter([0.0, 0.0] if "WHERE" in sql else [0.0, 0.0, 0.1])

        def monotonic(self) -> float:
            return next(self.steps, 2.0)

    monkeypatch.setattr("sql_guard_lite.executor.time", Clock())
    result = executor.run(sql)
    assert result.status == "timeout"
    assert result.row_count == 0 and not result.rows
    assert executor.audit()[0]["row_count"] == 0
