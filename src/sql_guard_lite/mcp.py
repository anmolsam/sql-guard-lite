"""Line-delimited MCP over standard I/O. A client can never choose the files."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import BinaryIO

from . import __version__
from .audit import AuditError
from .executor import SQLiteExecutor
from .guard import check

_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
_MAX_LINE = 1_048_576
_DESCRIPTIONS = {
    "sql_check": "Check a single SQL statement against the configured policy.",
    "sql_rewrite": "Return policy-approved SQL with a bounded outer LIMIT.",
    "sql_run": "Execute a bounded read-only query against the configured database.",
    "sql_audit": "List recent query fingerprints and verdicts, newest first.",
}
_Object = dict[str, object]


def _tool(name: str) -> _Object:
    audit = name == "sql_audit"
    return {
        "name": name,
        "description": _DESCRIPTIONS[name],
        "inputSchema": {
            "type": "object",
            "properties": (
                {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 1000,
                        "default": 20,
                    }
                }
                if audit
                else {"sql": {"type": "string"}}
            ),
            "required": [] if audit else ["sql"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "openWorldHint": False,
        },
    }


def _call(executor: SQLiteExecutor, params: _Object) -> _Object:
    name = params.get("name")
    args = params.get("arguments", {})
    if (
        not isinstance(name, str)
        or name not in _DESCRIPTIONS
        or not isinstance(args, dict)
    ):
        raise ValueError
    failed = False
    payload: _Object
    if name == "sql_audit":
        limit = args.get("limit", 20)
        if args.keys() - {"limit"} or type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError
        payload = {"entries": executor.audit(limit)}
    else:
        sql = args.get("sql")
        if args.keys() != {"sql"} or not isinstance(sql, str):
            raise ValueError
        if name == "sql_run":
            result = executor.run(sql)
            failed = not result.allowed
            payload = result.as_dict()
        else:
            verdict = check(sql, executor.policy)
            failed = name == "sql_rewrite" and not verdict.allowed
            payload = asdict(verdict)
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            }
        ],
        "structuredContent": payload,
        "isError": failed,
    }


def _error(request_id: object, code: int, message: str) -> _Object:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def handle(request: object, executor: SQLiteExecutor) -> _Object | None:
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
        return _error(None, -32600, "Invalid Request")
    method = request.get("method")
    request_id = request.get("id")
    if not isinstance(method, str) or type(request_id) not in (int, str, type(None)):
        return _error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None

    params = request.get("params", {})
    if not isinstance(params, dict):
        return _error(request_id, -32602, "Invalid params")
    result: _Object
    if method == "initialize":
        version = params.get("protocolVersion", _VERSIONS[0])
        if not isinstance(version, str):
            return _error(request_id, -32602, "Invalid params")
        result = {
            "protocolVersion": version if version in _VERSIONS else _VERSIONS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "sql-guard-lite", "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": [_tool(name) for name in _DESCRIPTIONS]}
    elif method == "tools/call":
        try:
            result = _call(executor, params)
        except ValueError:
            return _error(request_id, -32602, "Invalid tool or arguments")
        except (AuditError, OSError):
            return _error(request_id, -32603, "Audit or database unavailable")
    else:
        return _error(request_id, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _invalid_number(value: str) -> None:
    raise ValueError("Invalid JSON number")


def serve(executor: SQLiteExecutor, stdin: BinaryIO, stdout: BinaryIO) -> None:
    response: _Object | None
    while line := stdin.readline(_MAX_LINE + 1):
        if len(line) > _MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = stdin.readline(_MAX_LINE + 1)
            response = _error(None, -32700, "Message too large")
        else:
            try:
                request = json.loads(
                    line.decode("utf-8"), parse_constant=_invalid_number
                )
            except (ValueError, RecursionError):
                response = _error(None, -32700, "Parse error")
            else:
                response = handle(request, executor)
        if response is not None:
            stdout.write(
                json.dumps(response, separators=(",", ":")).encode("ascii") + b"\n"
            )
            stdout.flush()
