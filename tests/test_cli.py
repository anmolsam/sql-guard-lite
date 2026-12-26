from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sql_guard_lite import __version__, read_audit


def _cli(*args: str | Path, stdin: str = "") -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    return subprocess.run(
        [sys.executable, "-m", "sql_guard_lite", *args],
        input=stdin,
        text=True,
        encoding="utf-8",
        timeout=10,
        capture_output=True,
        env=env,
    )


def test_help_and_version() -> None:
    help_text = _cli("--help")
    assert help_text.returncode == 0
    for name in ("check", "rewrite", "run", "explain", "audit", "mcp"):
        assert name in help_text.stdout
    assert _cli("--version").stdout.strip() == __version__


@pytest.mark.parametrize("cmd", ["check", "rewrite"])
def test_static_denial_has_nonzero_status(cmd: str) -> None:
    result = _cli(cmd, "SELECT 1; DELETE FROM people")
    assert result.returncode == 1
    denial = json.loads(result.stdout)
    assert not denial["allowed"]
    assert denial["reasons"]
    assert denial["rewritten_sql"] is None


def test_check_from_stdin() -> None:
    result = _cli("check", stdin="SELECT\n'--';")
    assert result.returncode == 0
    assert json.loads(result.stdout) == {
        "allowed": True,
        "reasons": [],
        "rewritten_sql": "SELECT\n'--' LIMIT 100;",
    }


def test_rewrite_from_explicit_stdin_with_policy(tmp_path: Path) -> None:
    config = tmp_path / "rules.json"
    config.write_text('{"max_rows":3}', encoding="utf-8")
    result = _cli("rewrite", "--policy", config, "-", stdin="SELECT 1 LIMIT 30")
    assert result.returncode == 0
    assert result.stdout == "SELECT 1 LIMIT 3\n"
    assert not result.stderr


def test_run_and_audit_with_policy(
    tmp_path: Path, database: Path, ledger: Path
) -> None:
    config = tmp_path / "rules.json"
    config.write_text('{"max_rows":2,"denied_columns":["email"]}', encoding="utf-8")
    options = ("--db", database, "--audit", ledger, "--policy", config)
    result = _cli("run", *options, "SELECT id,name FROM people ORDER BY id")
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["columns"] == ["id", "name"]
    assert payload["rows"] == [[1, "Ada"], [2, "Bo"]]
    denied = _cli("run", *options, "SELECT email FROM people")
    assert denied.returncode == 1
    assert json.loads(denied.stdout)["status"] == "denied"
    logged = _cli("audit", "--audit", ledger, "--limit", "1")
    assert logged.returncode == 0
    (entry,) = json.loads(logged.stdout)
    assert entry["verdict"] == "denied"
    assert entry["fingerprint"] == json.loads(denied.stdout)["fingerprint"]


def test_run_sqlite_error_does_not_echo_query(database: Path, ledger: Path) -> None:
    result = _cli(
        "run", "--db", database, "--audit", ledger, "SELECT example_unknown FROM people"
    )
    assert result.returncode == 1
    assert json.loads(result.stdout)["status"] == "error"
    assert "example_unknown" not in result.stdout + result.stderr


def test_explain_requires_opt_in(tmp_path: Path, database: Path, ledger: Path) -> None:
    args = ("explain", "--db", database, "--audit", ledger, "SELECT name FROM people")
    denied = _cli(*args)
    assert denied.returncode == 1
    assert "EXPLAIN" in json.loads(denied.stdout)["reasons"][0]
    config = tmp_path / "rules.json"
    config.write_text('{"allow_explain": true}', encoding="utf-8")
    result = _cli(*args, "--policy", config)
    assert result.returncode == 0
    assert "detail" in json.loads(result.stdout)["columns"]
    assert "Ada" not in result.stdout


def test_cli_configuration_errors_are_concise(tmp_path: Path, database: Path) -> None:
    config = tmp_path / "rules.json"
    config.write_text('{"max_row": 10}', encoding="utf-8")
    for result in (
        _cli("check", "--policy", config, "SELECT 1"),
        _cli("run", "--db", database, "--audit", database, "SELECT 1"),
        _cli("audit", "--audit", database),
        _cli("run", "SELECT 1"),
    ):
        assert result.returncode == 2
        assert not result.stdout
        assert result.stderr and "Traceback" not in result.stderr


def test_mcp_stdio_session(tmp_path: Path, database: Path, ledger: Path) -> None:
    config = tmp_path / "rules.json"
    config.write_text('{"allowed_tables":["people"],"max_rows":1}', encoding="utf-8")
    messages: list[dict[str, object]] = [
        {
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
        {"method": "notifications/initialized"},
        {"id": "ping", "method": "ping"},
        {"id": 2, "method": "tools/list"},
    ]
    calls: list[tuple[str, dict[str, object]]] = [
        ("sql_check", {"sql": "SELECT id FROM private"}),
        ("sql_rewrite", {"sql": "SELECT 1 LIMIT 1000"}),
        ("sql_run", {"sql": "SELECT name FROM people ORDER BY id"}),
        ("sql_run", {"sql": "DROP TABLE people"}),
        ("sql_audit", {"limit": 2}),
        ("sql_rewrite", {"sql": "PRAGMA query_only=OFF"}),
    ]
    for i, (name, args) in enumerate(calls, start=3):
        messages.append(
            {
                "id": i,
                "method": "tools/call",
                "params": {"name": name, "arguments": args},
            }
        )
    request = "".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in messages)
    result = _cli(
        "mcp", "--db", database, "--audit", ledger, "--policy", config, stdin=request
    )
    assert result.returncode == 0 and not result.stderr
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    assert [r["id"] for r in replies] == [0, "ping", 2, 3, 4, 5, 6, 7, 8]
    assert all(r["jsonrpc"] == "2.0" and "error" not in r for r in replies)
    init, ping, listing, *outputs = [r["result"] for r in replies]
    assert init["protocolVersion"] == "2025-06-18"
    assert init["serverInfo"] == {"name": "sql-guard-lite", "version": __version__}
    assert init["capabilities"] == {"tools": {"listChanged": False}}
    assert ping == {}
    tools = listing["tools"]
    assert [tool["name"] for tool in tools] == [
        "sql_check",
        "sql_rewrite",
        "sql_run",
        "sql_audit",
    ]
    for tool in tools:
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["inputSchema"]["type"] == "object"
        assert tool["inputSchema"]["additionalProperties"] is False
        assert tool["inputSchema"]["required"] == (
            [] if tool["name"] == "sql_audit" else ["sql"]
        )
    for output in outputs:
        (content,) = output["content"]
        assert content["type"] == "text"
        assert json.loads(content["text"]) == output["structuredContent"]
    assert [out["isError"] for out in outputs] == [
        False,
        False,
        False,
        True,
        False,
        True,
    ]
    checked, rewritten, ran, blocked, audit, bad = [
        out["structuredContent"] for out in outputs
    ]
    assert checked["allowed"] is False
    assert rewritten["rewritten_sql"] == "SELECT 1 LIMIT 1"
    assert ran["rows"] == [["Ada"]]
    assert blocked["status"] == "denied"
    assert audit["entries"] == read_audit(ledger)
    assert [e["verdict"] for e in audit["entries"]] == ["denied", "allowed"]
    assert bad["rewritten_sql"] is None


def test_cli_uses_the_same_utf8_bytes_as_the_budget(
    database: Path, ledger: Path
) -> None:
    result = _cli("run", "--db", database, "--audit", ledger, "SELECT 'é'")
    assert result.returncode == 0
    assert '"rows":[["é"]]' in result.stdout
    assert json.loads(result.stdout)["byte_count"] == len('[["é"]]'.encode())
