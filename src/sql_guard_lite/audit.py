"""A separate WAL ledger. SQL, values and exception messages never enter it."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

_APPLICATION_ID = 0x53474C31
_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64),
    verdict TEXT NOT NULL CHECK (verdict IN ('allowed', 'denied', 'timeout', 'error')),
    row_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL,
    elapsed_ms REAL NOT NULL,
    truncated INTEGER NOT NULL
)
"""


class AuditError(RuntimeError):
    """The ledger could not safely be read or written."""


def _files(path: Path) -> set[Path | tuple[int, int]]:
    identities: set[Path | tuple[int, int]] = set()
    for suffix in ("", "-wal", "-shm", "-journal"):
        file = Path(str(path) + suffix)
        identities.add(file.resolve())
        try:
            info = file.stat()
        except FileNotFoundError:
            continue
        identities.add((info.st_dev, info.st_ino))
    return identities


def ensure_separate(database: Path, ledger: Path) -> None:
    if _files(database) & _files(ledger):
        raise ValueError("Database and audit ledger must use separate files")


def _validate(db: sqlite3.Connection, *, create: bool = False) -> bool:
    """Read the header and schema from the same snapshot during first use."""
    db.execute("PRAGMA trusted_schema = OFF")
    db.execute("BEGIN")
    app_id = db.execute("PRAGMA application_id").fetchone()[0]
    if app_id == _APPLICATION_ID:
        return True
    if (
        create
        and app_id == 0
        and not db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
    ):
        return False
    raise AuditError("File is not a sql-guard-lite audit ledger")


def record(
    path: Path,
    fingerprint: str,
    verdict: str,
    row_count: int,
    byte_count: int,
    elapsed_ms: float,
    truncated: bool,
) -> None:
    try:
        with closing(sqlite3.connect(path.as_uri(), uri=True)) as db, db:
            initialized = _validate(db, create=True)
            db.commit()
            if db.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise AuditError("Audit ledger requires WAL mode")
            db.execute("BEGIN IMMEDIATE")
            if not initialized:
                db.execute(f"PRAGMA application_id = {_APPLICATION_ID}")
                db.execute(_SCHEMA)
            db.execute(
                """INSERT INTO audit_log
                   (fingerprint, verdict, row_count, byte_count, elapsed_ms, truncated)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (fingerprint, verdict, row_count, byte_count, elapsed_ms, truncated),
            )
    except sqlite3.Error as exc:
        raise AuditError("Cannot record audit event") from exc


def read_audit(path: str | Path, limit: int = 20) -> list[dict[str, object]]:
    """Read the newest entries without creating or modifying the ledger."""
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError("Audit limit must be an integer from 1 to 1000")
    file = Path(path).resolve()
    if not file.exists():
        return []
    try:
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA query_only = ON")
            _validate(db)
            db.row_factory = sqlite3.Row
            return [
                dict(row)
                for row in db.execute(
                    """SELECT id, created_at, fingerprint, verdict, row_count,
                              byte_count, elapsed_ms, truncated FROM audit_log
                       ORDER BY id DESC LIMIT ?""",
                    (limit,),
                )
            ]
    except sqlite3.Error as exc:
        raise AuditError("Cannot read audit ledger") from exc
