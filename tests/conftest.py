from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from sql_guard_lite import SQLiteExecutor


@pytest.fixture
def database(tmp_path: Path) -> Path:
    path = tmp_path / "sample #1.sqlite"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(
            """
            CREATE TABLE people (
                id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, ssn TEXT
            );
            INSERT INTO people VALUES
                (1, 'Ada', 'a@example.test', '111', '123'),
                (2, 'Bo', 'b@example.test', '222', '456'),
                (3, 'Cam', 'c@example.test', '333', '789'),
                (4, 'Dee', NULL, NULL, NULL);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, person INTEGER, total REAL);
            INSERT INTO orders VALUES (1, 1, 3.5), (2, 2, 5), (3, 1, 12);
            CREATE TABLE private (id INTEGER PRIMARY KEY, email TEXT);
            INSERT INTO private VALUES (1, 'a@example.test');
            CREATE VIEW contacts AS SELECT email AS label FROM people;
            CREATE VIEW hidden AS SELECT id FROM private;
            CREATE TABLE "drop" ("delete" TEXT, "a""b" TEXT);
            INSERT INTO "drop" VALUES ('one', 'two');
            """
        )
    return path


@pytest.fixture
def ledger(tmp_path: Path) -> Path:
    return tmp_path / "events.sqlite"


@pytest.fixture
def executor(database: Path, ledger: Path) -> SQLiteExecutor:
    return SQLiteExecutor(database, ledger)
