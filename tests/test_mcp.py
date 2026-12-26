from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from sql_guard_lite import SQLiteExecutor
from sql_guard_lite.mcp import handle, serve


@pytest.mark.parametrize(
    ("message", "code"),
    [
        (None, -32600),
        ([], -32600),
        ({"id": 1, "method": "ping"}, -32600),
        ({"jsonrpc": "1.0", "id": 1, "method": "ping"}, -32600),
        ({"jsonrpc": "2.0", "id": False, "method": "ping"}, -32600),
        ({"jsonrpc": "2.0", "id": {}, "method": "ping"}, -32600),
        ({"jsonrpc": "2.0", "id": 1}, -32600),
        ({"jsonrpc": "2.0", "id": 1, "method": "execute"}, -32601),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}, -32602),
        (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": 10},
            },
            -32602,
        ),
    ],
)
def test_invalid_requests(message: object, code: int, executor: SQLiteExecutor) -> None:
    response = handle(message, executor)
    assert response and response["jsonrpc"] == "2.0"
    error = response["error"]
    assert isinstance(error, dict) and error["code"] == code


@pytest.mark.parametrize(
    "params",
    [
        {},
        {"name": "sql_write", "arguments": {"sql": "SELECT 1"}},
        {"name": "sql_run"},
        {"name": "sql_run", "arguments": {"sql": 1}},
        {"name": "sql_run", "arguments": {"sql": "SELECT 1", "db": "other.db"}},
        {"name": "sql_check", "arguments": {"sql": "SELECT 1", "policy": {}}},
        {"name": "sql_rewrite", "arguments": []},
        {"name": "sql_audit", "arguments": {"path": "other.db"}},
        {"name": "sql_audit", "arguments": {"limit": -1}},
        {"name": "sql_audit", "arguments": {"limit": False}},
        {"name": "sql_audit", "arguments": {"limit": 1001}},
        {"name": "sql_audit", "arguments": {"sql": "SELECT *"}},
    ],
)
def test_bad_calls_fail_without_side_effects(
    params: object, executor: SQLiteExecutor, ledger: Path
) -> None:
    msg = {"jsonrpc": "2.0", "id": "x", "method": "tools/call", "params": params}
    response = handle(msg, executor)
    assert response and response["id"] == "x"
    error = response["error"]
    assert isinstance(error, dict) and error["code"] == -32602
    assert not ledger.exists()


def test_notifications_never_run_sql(executor: SQLiteExecutor, ledger: Path) -> None:
    msg = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "sql_run", "arguments": {"sql": "SELECT 1"}},
    }
    assert handle(msg, executor) is None
    assert not ledger.exists()


def test_initialize_selects_supported_version(executor: SQLiteExecutor) -> None:
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "unknown"},
    }
    response = handle(msg, executor)
    assert response
    result = response["result"]
    assert isinstance(result, dict) and result["protocolVersion"] == "2025-11-25"


@pytest.mark.parametrize(
    "invalid", [b"{", b"\xff", b"NaN", b"[" * 2000, b"x" * 1048578]
)
def test_malformed_line_does_not_poison_next_request(
    invalid: bytes, executor: SQLiteExecutor
) -> None:
    stream = io.BytesIO(invalid + b'\n{"jsonrpc":"2.0","method":"ping","id":7}\n')
    output = io.BytesIO()
    serve(executor, stream, output)
    error, ping = map(json.loads, output.getvalue().splitlines())
    assert error["id"] is None
    assert error["error"]["code"] == -32700
    assert ping == {"jsonrpc": "2.0", "id": 7, "result": {}}


def test_unavailable_ledger_is_a_protocol_error(database: Path, tmp_path: Path) -> None:
    executor = SQLiteExecutor(database, tmp_path / "missing" / "events.sqlite")
    msg = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "id": 0,
        "params": {"name": "sql_run", "arguments": {"sql": "SELECT name FROM people"}},
    }
    response = handle(msg, executor)
    assert response and "result" not in response
    assert "Ada" not in str(response)
    error = response["error"]
    assert isinstance(error, dict) and error["code"] == -32603
