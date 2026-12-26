from __future__ import annotations

import hashlib
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from sql_guard_lite import AuditError, SQLiteExecutor, read_audit


def test_audit_records_hash_verdict_counts_and_latency(
    executor: SQLiteExecutor, ledger: Path
) -> None:
    sql = "SELECT name FROM people WHERE id <= 2 /* sample-literal-581 */"
    result = executor.run(sql)
    digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()
    assert result.fingerprint == digest
    (event,) = executor.audit()
    assert event["fingerprint"] == digest
    assert event["verdict"] == "allowed"
    assert event["row_count"] == 2
    assert event["byte_count"] == result.byte_count
    assert event["elapsed_ms"] == result.elapsed_ms
    assert event["truncated"] == 0
    assert event["created_at"]
    with closing(sqlite3.connect(ledger)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert b"sample-literal-581" not in ledger.read_bytes()


def test_audit_does_not_persist_query_or_result_values(
    executor: SQLiteExecutor, ledger: Path
) -> None:
    marker = "sample-literal-3791"
    for sql in (
        f"SELECT '{marker}' AS label",
        f"SELECT 1 FROM {marker.replace('-', '_')}",
        f"SELECT 'a' ; DELETE FROM people WHERE name='{marker}'",
        "SELECT email FROM people",
    ):
        result = executor.run(sql)
        assert result.fingerprint == hashlib.sha256(sql.encode("utf-8")).hexdigest()
        assert marker not in str(result.reasons)
    events = executor.audit()
    assert [e["verdict"] for e in events] == ["allowed", "denied", "error", "allowed"]
    assert [e["row_count"] for e in events] == [4, 0, 0, 1]
    for file in ledger.parent.glob(ledger.name + "*"):
        raw = file.read_bytes()
        for value in (
            marker,
            marker.replace("-", "_"),
            "a@example.test",
            "DELETE FROM people",
        ):
            assert value.encode() not in raw


def test_audit_is_newest_first_and_bounded(
    executor: SQLiteExecutor, ledger: Path
) -> None:
    assert executor.audit() == []
    assert not ledger.exists()
    for i in range(4):
        executor.run(f"SELECT {i}")
    assert [e["id"] for e in read_audit(ledger, limit=2)] == [4, 3]
    assert len(read_audit(ledger)) == 4


@pytest.mark.parametrize("limit", [0, -1, 1001, True])
def test_bad_audit_limit(limit: int, ledger: Path) -> None:
    with pytest.raises(ValueError):
        read_audit(ledger, limit)


@pytest.mark.parametrize("alias", ["same", "relative", "symlink", "hardlink"])
def test_same_database_is_rejected(database: Path, ledger: Path, alias: str) -> None:
    if alias == "same":
        ledger = database
    elif alias == "relative":
        ledger = database.parent / "sub" / ".." / database.name
    elif alias == "symlink":
        ledger.symlink_to(database)
    else:
        ledger.hardlink_to(database)
    before = database.read_bytes()
    with pytest.raises(ValueError, match="separate"):
        SQLiteExecutor(database, ledger)
    assert before == database.read_bytes()


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_sidecar_collisions_are_rejected(database: Path, suffix: str) -> None:
    with pytest.raises(ValueError, match="separate"):
        SQLiteExecutor(database, str(database) + suffix)


def test_recheck_identity_before_writing(
    database: Path, ledger: Path, executor: SQLiteExecutor
) -> None:
    before = database.read_bytes()
    ledger.hardlink_to(database)
    with pytest.raises(ValueError, match="separate"):
        executor.run("DELETE FROM people")
    assert database.read_bytes() == before


def test_audit_path_must_not_be_an_unrelated_database(
    database: Path, ledger: Path
) -> None:
    with closing(sqlite3.connect(ledger)) as db:
        db.execute("CREATE TABLE existing (x TEXT)")
    before = ledger.read_bytes()
    with pytest.raises(AuditError):
        SQLiteExecutor(database, ledger).run("SELECT 1")
    with pytest.raises(AuditError):
        read_audit(ledger)
    assert before == ledger.read_bytes()


def test_unavailable_ledger_never_returns_unlogged_rows(
    database: Path, tmp_path: Path
) -> None:
    missing = tmp_path / "missing" / "events.sqlite"
    with pytest.raises(AuditError):
        SQLiteExecutor(database, missing).run("SELECT name FROM people")
    assert not missing.exists()


def test_concurrent_first_use(executor: SQLiteExecutor) -> None:
    queries = [f"SELECT {i}" for i in range(24)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(executor.run, queries))
    assert all(r.allowed for r in results)
    entries = executor.audit(24)
    assert len(entries) == 24
    assert {e["fingerprint"] for e in entries} == {r.fingerprint for r in results}


def test_corrupt_ledger_fails_closed(database: Path, ledger: Path) -> None:
    original = b"malformed test data"
    ledger.write_bytes(original)
    with pytest.raises(AuditError, match="Cannot read"):
        read_audit(ledger)
    with pytest.raises(AuditError, match="Cannot record"):
        SQLiteExecutor(database, ledger).run("SELECT 1")
    assert ledger.read_bytes() == original
