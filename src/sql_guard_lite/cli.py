"""Command-line interface for SQL checks, execution and MCP."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .audit import AuditError, read_audit
from .executor import SQLiteExecutor
from .guard import check
from .lexer import MAX_SQL_BYTES
from .mcp import serve
from .policy import Policy


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sql-guard", description="Check and run read-only SQL for SQLite."
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("check", "Print a policy verdict as JSON"),
        ("rewrite", "Print the approved, row-bounded SQL"),
        ("run", "Execute a guarded query and record its verdict"),
        ("explain", "Run EXPLAIN QUERY PLAN when enabled in policy"),
        ("audit", "Read the newest ledger entries"),
        ("mcp", "Serve four read-only MCP tools over stdio"),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text)
        if name != "audit":
            cmd.add_argument("--policy", type=Path, help="JSON policy file")
        if name in ("run", "explain", "mcp"):
            cmd.add_argument(
                "--db", required=True, type=Path, help="Existing SQLite database"
            )
        if name in ("run", "explain", "mcp", "audit"):
            cmd.add_argument(
                "--audit", required=True, type=Path, help="Separate SQLite ledger"
            )
        if name == "audit":
            cmd.add_argument(
                "--limit", type=int, default=20, help="Entries to show (1-1000)"
            )
        elif name != "mcp":
            cmd.add_argument(
                "sql", nargs="?", default="-", help="SQL or - for stdin (default)"
            )
    return parser


def _print_json(value: object) -> None:
    print(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "audit":
            _print_json(read_audit(args.audit, args.limit))
            return 0
        policy = Policy.from_json(args.policy) if args.policy else Policy()
        if args.command == "mcp":
            serve(
                SQLiteExecutor(args.db, args.audit, policy),
                sys.stdin.buffer,
                sys.stdout.buffer,
            )
            return 0

        sql = sys.stdin.read(MAX_SQL_BYTES + 1) if args.sql == "-" else args.sql
        if args.command in ("check", "rewrite"):
            verdict = check(sql, policy)
            if args.command == "rewrite" and verdict.allowed:
                print(verdict.rewritten_sql)
            else:
                _print_json(asdict(verdict))
            return 0 if verdict.allowed else 1

        if args.command == "explain":
            sql = "EXPLAIN QUERY PLAN " + sql
        result = SQLiteExecutor(args.db, args.audit, policy).run(sql)
        _print_json(result.as_dict())
        return 0 if result.allowed else 1
    except (AuditError, ValueError, OSError) as exc:
        print(f"sql-guard: {exc}", file=sys.stderr)
        return 2
