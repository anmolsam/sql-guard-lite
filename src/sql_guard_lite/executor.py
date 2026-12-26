"""Read-only SQLite execution with independent authorization and audit logging."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .audit import ensure_separate, read_audit, record
from .guard import check, permits_function
from .policy import Policy

_Cell = str | int | float | bytes | None
_Row = tuple[_Cell, ...]
_Status = Literal["allowed", "denied", "timeout", "error"]


def _wire_row(row: _Row) -> list[object]:
    values: list[object] = []
    for value in row:
        if isinstance(value, bytes):
            values.append({"hex": value.hex()})
        elif isinstance(value, float) and not math.isfinite(value):
            values.append({"float": str(value)})
        else:
            values.append(value)
    return values


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    status: _Status
    reasons: tuple[str, ...]
    fingerprint: str
    elapsed_ms: float
    columns: tuple[str, ...]
    rows: tuple[_Row, ...]
    byte_count: int
    truncated: bool

    @property
    def allowed(self) -> bool:
        return self.status == "allowed"

    @property
    def row_count(self) -> int:
        return len(self.rows)

    def as_dict(self) -> dict[str, object]:
        return {
            "allowed": self.allowed,
            "status": self.status,
            "reasons": self.reasons,
            "fingerprint": self.fingerprint,
            "elapsed_ms": self.elapsed_ms,
            "columns": self.columns,
            "rows": [_wire_row(row) for row in self.rows],
            "row_count": self.row_count,
            "byte_count": self.byte_count,
            "truncated": self.truncated,
        }


class _Authorizer:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy
        self.denied = False

    def __call__(
        self,
        action: int,
        arg1: str | None,
        arg2: str | None,
        database: str | None,
        source: str | None,
    ) -> int:
        if action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE):
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION and arg2 and permits_function(arg2):
            return sqlite3.SQLITE_OK
        # COUNT(*) can report a table read with no database or column name.
        if (
            action == sqlite3.SQLITE_READ
            and database in (None, "main")
            and arg1
            and self.policy.permits_table(arg1)
            and (not arg2 or self.policy.permits_column(arg2))
        ):
            return sqlite3.SQLITE_OK
        self.denied = True
        return sqlite3.SQLITE_DENY


@dataclass(frozen=True, slots=True)
class _Data:
    columns: tuple[str, ...] = ()
    rows: tuple[_Row, ...] = ()
    byte_count: int = 0
    truncated: bool = False


def _fetch(cursor: sqlite3.Cursor, policy: Policy, deadline: float) -> _Data:
    columns = tuple(field[0] for field in cursor.description)
    rows: list[_Row] = []
    size = 0
    truncated = False
    for row in cursor:
        if time.monotonic() >= deadline:
            raise TimeoutError
        if len(rows) >= policy.max_rows or any(
            isinstance(cell, (bytes, str)) and len(cell) > policy.max_bytes - size
            for cell in row
        ):
            truncated = True
            break
        encoded = json.dumps(_wire_row(row), ensure_ascii=False, separators=(",", ":"))
        # Account for the outer array brackets once and commas between rows.
        new_size = size + len(encoded.encode("utf-8")) + (1 if rows else 2)
        if new_size > policy.max_bytes:
            truncated = True
            break
        rows.append(row)
        size = new_size
    return _Data(columns, tuple(rows), size, truncated)


class SQLiteExecutor:
    """Each run uses a fresh read-only connection and records one verdict."""

    def __init__(
        self,
        database: str | Path,
        audit_path: str | Path,
        policy: Policy | None = None,
    ) -> None:
        self.database = Path(database).resolve()
        self.audit_path = Path(audit_path).resolve()
        self.policy = policy or Policy()
        ensure_separate(self.database, self.audit_path)
        if not self.database.is_file():
            raise FileNotFoundError("Expected an existing SQLite database file")

    def _execute(self, sql: str) -> tuple[_Status, tuple[str, ...], _Data]:
        authorizer = _Authorizer(self.policy)
        seconds = self.policy.timeout_ms / 1000
        deadline = time.monotonic() + seconds
        uri = self.database.as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True, timeout=seconds)) as db:
                db.execute("PRAGMA query_only = ON")
                if db.execute("PRAGMA query_only").fetchone() != (1,):
                    return "error", ("Read-only mode unavailable",), _Data()
                db.execute("PRAGMA trusted_schema = OFF")
                db.set_authorizer(authorizer)
                db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 500)
                data = _fetch(db.execute(sql), self.policy, deadline)
                if time.monotonic() >= deadline:
                    raise TimeoutError
                return "allowed", (), data
        except (sqlite3.Error, TimeoutError, UnicodeError, OverflowError):
            if authorizer.denied:
                return "denied", ("SQLite authorizer denied access",), _Data()
            if time.monotonic() >= deadline:
                return "timeout", ("Query timed out",), _Data()
            return "error", ("SQLite could not execute the query",), _Data()

    def run(self, sql: str) -> ExecutionResult:
        start = time.monotonic()
        fingerprint = hashlib.sha256(sql.encode("utf-8", "surrogatepass")).hexdigest()
        verdict = check(sql, self.policy)
        status: _Status
        if verdict.rewritten_sql is None:
            status, reasons, data = "denied", verdict.reasons, _Data()
        else:
            status, reasons, data = self._execute(verdict.rewritten_sql)
        elapsed = (time.monotonic() - start) * 1000
        ensure_separate(self.database, self.audit_path)
        record(
            self.audit_path,
            fingerprint,
            status,
            len(data.rows),
            data.byte_count,
            elapsed,
            data.truncated,
        )
        return ExecutionResult(
            status,
            reasons,
            fingerprint,
            elapsed,
            data.columns,
            data.rows,
            data.byte_count,
            data.truncated,
        )

    def audit(self, limit: int = 20) -> list[dict[str, object]]:
        return read_audit(self.audit_path, limit)
