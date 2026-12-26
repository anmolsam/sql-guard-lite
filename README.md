# sql-guard-lite

Give an agent a way to query a local SQLite database with explicit read permissions, bounded results, and an audit trail. Use the Python API, the `sql-guard` CLI, or a four-tool MCP server.

Python 3.10+ · Standard library only at runtime · MIT

## Quickstart

Install from the repository root in a virtual environment.

```sh
python -m pip install .
sql-guard --help
sql-guard rewrite 'SELECT name FROM people LIMIT 5000'
```

The last command prints `SELECT name FROM people LIMIT 100`. Static checks and rewriting work without a database.

Create a small example database in a fresh directory.

```sh
python - <<'PY'
import sqlite3
from contextlib import closing

with closing(sqlite3.connect("demo.sqlite")) as db, db:
    db.execute("CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
    db.executemany("INSERT INTO people VALUES (?, ?, ?)", [
        (1, "Ada", "a@example.test"),
        (2, "Bo", "b@example.test"),
    ])
PY
```

Save this example as `policy.json`. Deny rules take precedence over allowlists.

```json
{
  "allowed_tables": ["people"],
  "denied_tables": ["private"],
  "allowed_columns": ["id", "name"],
  "denied_columns": ["email", "phone", "ssn"],
  "allow_explain": true,
  "max_rows": 25,
  "max_bytes": 65536,
  "timeout_ms": 500,
  "max_joins": 2,
  "max_subquery_depth": 3
}
```

Run a query and inspect its audit entry.

```sh
sql-guard run --db demo.sqlite --audit events.sqlite --policy policy.json \
  'SELECT id, name FROM people ORDER BY id'
sql-guard audit --audit events.sqlite --limit 1
```

The first command returns rows `[[1,"Ada"],[2,"Bo"]]` in a JSON result. The second shows a SHA-256 fingerprint, verdict, row and byte counts, latency, and timestamp.

## Python API

```python
from sql_guard_lite import Policy, SQLiteExecutor, check, rewrite

policy = Policy.from_json("policy.json")
blocked = check("SELECT email FROM people", policy)
assert not blocked.allowed
assert blocked.rewritten_sql is None

sql = "SELECT id, name FROM people ORDER BY id LIMIT 500 OFFSET 0"
assert rewrite(sql, policy).endswith("LIMIT 25 OFFSET 0")

runner = SQLiteExecutor("demo.sqlite", "events.sqlite", policy)
result = runner.run(sql)
if result.allowed:
    print(result.columns, result.rows)
else:
    print(result.status, result.reasons)
print(runner.audit(limit=1))
```

- `check(sql, policy)` returns a `Verdict` with `allowed`, `reasons`, and `rewritten_sql`.
- `rewrite(sql, policy)` returns approved SQL or raises `PolicyViolation`.
- `SQLiteExecutor.run(sql)` always checks its input. Pass it the original SQL to keep the fingerprint consistent. Its `ExecutionResult.status` is `allowed`, `denied`, `timeout`, or `error`. A failed audit write raises `AuditError` and withholds the result.
- `sql_guard_lite.lexer.tokenize` exposes tokens with original character offsets. `sql_guard_lite.parser.parse` returns a statement whose `query.walk()` yields each query scope with its depth.

## How a query runs

```text
 Python API           CLI           MCP over stdio
     +-----------------+-----------------+
                       |
                       v
             Lexer and SELECT parser
          tokens, CTEs, joins, subqueries
                       |
                       v
              Policy and outer LIMIT ----> check / rewrite verdict
                       |
                  run / explain
                       |
            +----------+-----------+
            |                      |
          denied                approved
            |                      |
            |                      v
            |           SQLite connection (mode=ro)
            |           query_only + authorizer
            |           deadline + row/byte caps
            |                      |
            +----------+-----------+
                       v
            Separate WAL audit ledger ----> audit
                       |
                Return the result
```

The executor opens a fresh connection to an existing file using a percent-encoded URI. It enables `query_only`, disables trusted schema execution, and installs an authorizer that permits only reads, SELECTs, recursion and approved functions. The callback checks SQLite's resolved tables and columns, including reads through views. The agent cannot attach databases, change pragmas, load extensions, or choose an alternative file via SQL.

The ledger uses its own connection. The executor rejects shared paths, symbolic links or hard links to the same file, and collisions with SQLite journal files. It also refuses to initialize a ledger over an unrelated populated SQLite database. Use operator-controlled directories for both files.

Every execution attempt records the SHA-256 digest of the exact input SQL encoded as UTF-8, including whitespace and comments. The ledger stores no SQL text, bound values, result data, or database error messages. Identical queries have identical fingerprints. Restrict ledger access because a guessed query can be compared with its digest. Static checks, rewrites and audit reads do not create events.

## Policy reference

The constructor `Policy(...)` accepts the same keys as the JSON file. Unknown keys, duplicate keys, invalid types, and out-of-range budgets are rejected.

| Key | Default | Effect |
| --- | --- | --- |
| `allowed_tables` | `null` | Allow all otherwise permitted tables. An empty list allows no physical tables. |
| `denied_tables` | `[]` | Block named tables in every query scope. |
| `allowed_columns` | `null` | Restrict column names across all tables when supplied. |
| `denied_columns` | `[]` | Block references in projections, joins, filters, sorting, grouping, and subqueries. |
| `allow_explain` | `false` | Permit `EXPLAIN QUERY PLAN` over an approved SELECT. |
| `max_rows` | `100` | Cap the outer LIMIT and independently cap fetched rows. |
| `max_bytes` | `1048576` | Bound the compact UTF-8 JSON row array. |
| `timeout_ms` | `1000` | Set a monotonic deadline for SQLite execution and fetching. |
| `max_joins` | `4` | Count explicit and comma joins across the whole statement. |
| `max_subquery_depth` | `4` | Count nested queries and CTE bodies from depth zero. |

Use unqualified names such as `people` and `email`. Matching follows SQLite's ASCII case folding. A reference to `main.people` is checked as `people`. A CTE name is local to its scope. Column rules also apply to names referenced from derived tables. Any column restriction blocks wildcard projections and `NATURAL JOIN`, whose columns cannot be determined from the SQL alone. `COUNT(*)` and arithmetic multiplication remain available.

A missing outer `LIMIT` is inserted before trailing comments or the final semicolon. Oversized and negative counts are clamped. Zero and smaller counts are preserved. Both `LIMIT count OFFSET offset` and `LIMIT offset, count` keep the offset unchanged. Counts and offsets must be signed decimal integer literals within the supported 64-bit range. Expressions and parameters fail closed.

The byte budget includes array brackets and separators for nonempty rows. An empty result costs zero. A partial row is never returned. Python rows retain native SQLite types. JSON represents blobs as `{"hex":"00ff"}` and nonfinite numbers as tagged strings such as `{"float":"inf"}`. Column headings, execution metadata and transport envelopes are outside this budget. `truncated` means the fetcher discarded a row at a configured cap. A SQL LIMIT can finish the query before that happens.

## CLI reference

| Command | Output |
| --- | --- |
| `sql-guard check [--policy FILE] [SQL]` | JSON verdict and approved rewrite |
| `sql-guard rewrite [--policy FILE] [SQL]` | SQL on success, JSON verdict on denial |
| `sql-guard run --db FILE --audit FILE [--policy FILE] [SQL]` | JSON execution result |
| `sql-guard explain --db FILE --audit FILE [--policy FILE] [SQL]` | Query plan for the supplied SELECT, subject to `allow_explain` |
| `sql-guard audit --audit FILE [--limit N]` | Newest entries first, default 20, range 1 to 1000 |
| `sql-guard mcp --db FILE --audit FILE [--policy FILE]` | Newline-delimited JSON-RPC on standard I/O |

Omit SQL or pass `-` to read it from stdin. This keeps query text out of process arguments. Exit status 0 means success, 1 means denial, timeout or query error, and 2 indicates a usage, configuration, or storage error.

```sh
printf '%s\n' 'SELECT id FROM people' | sql-guard check --policy policy.json
sql-guard explain --db demo.sqlite --audit events.sqlite --policy policy.json \
  'SELECT name FROM people WHERE id = 1'
```

## MCP usage

Configure the client to start the command with fixed paths. Replace the example paths with absolute paths on the host.

```json
{
  "mcpServers": {
    "reports": {
      "command": "sql-guard",
      "args": [
        "mcp",
        "--db", "/data/demo.sqlite",
        "--audit", "/logs/events.sqlite",
        "--policy", "/config/policy.json"
      ]
    }
  }
}
```

The server supports `initialize`, `ping`, `tools/list`, and `tools/call`. Use one JSON-RPC 2.0 message per line. Notifications produce no output. Tool results include JSON text in `content` and the same object in `structuredContent`.

| Read-only tool | Arguments | Result |
| --- | --- | --- |
| `sql_check` | `{"sql":"SELECT id FROM people"}` | Verdict, including ordinary policy denials |
| `sql_rewrite` | `{"sql":"SELECT id FROM people LIMIT 999"}` | Verdict with bounded SQL on success |
| `sql_run` | `{"sql":"SELECT id FROM people"}` | Audited execution result |
| `sql_audit` | `{"limit":5}` or `{}` | Object containing recent `entries` |

The tools cannot override the configured policy or paths. A denied rewrite or failed run sets `isError`. Invalid tool arguments produce a JSON-RPC error.

## Why regex-only SQL filters fail

An LLM may copy SQL from untrusted context or produce a perfectly reasonable query containing suspicious text. A single substring or start-of-string check cannot distinguish these cases reliably.

| SQL fragment | What matters |
| --- | --- |
| `SELECT 'it''s fine; DROP TABLE x'` | The escaped quote, semicolon and keyword are literal data. |
| `SELECT "delete", [update] FROM "order"` | Quoted identifiers name objects. They still need permission checks. |
| `DR/**/OP` or `SELECT/* note */1` | Blind comment removal can join tokens. The lexer separates tokens and the guard rejects split keywords. |
| `SELECT /* outer /* inner */ ; DELETE FROM t */ 1` | SQLite ends a comment at the first closing delimiter. Nested comments are blanked before execution so the engine sees the same query the guard checked. |
| `sElEcT` with tabs, line breaks or leading comments | Token boundaries and keyword case matter more than a fixed prefix. |
| `SELECT 1; DELETE FROM t` | A safe first statement says nothing about a second one. Only a single trailing semicolon is accepted. |
| `WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x` | A CTE body can contain a mutation in SQL dialects that allow writable CTEs. Each body must pass inspection. |
| `SELECT * FROM (SELECT id FROM t LIMIT 1) AS q` | An inner LIMIT does not bound the outer result in general. The parser records query scopes. |

## Scope and operational limits

- The parser covers a conservative SQLite SELECT subset, including `WITH RECURSIVE`, compound SELECTs, and nested subqueries. It checks policy before SQLite validates full syntax and resolves the schema. Always execute through `SQLiteExecutor` for database-level enforcement.
- SQLite escapes quotes by doubling them. Backslashes are ordinary characters. Bind parameters, attached schemas, table-valued functions, and unknown scalar functions are excluded. Input is limited to 128 KiB and 64 levels of parentheses. MCP request lines are limited to 1 MiB.
- The defaults permit broad reads. Configure explicit allowlists before exposing a database to an agent. Review views and the underlying schema. These rules do not provide row-level access control or prevent inference from permitted aggregates.
- SQLite's progress handler checks the wall clock between batches of VM instructions. A single expensive operation or blocked system call may overrun the deadline. The row budget limits returned data. SQLite can still allocate memory for sorts, expressions, and intermediate results. Use process-level resource limits for hostile workloads.

## Development

```sh
python -m pip install . pytest ruff mypy
sql-guard --help
pytest -q
ruff check .
ruff format --check .
mypy --strict src tests
```

CI runs these checks on Python 3.10, 3.12 and 3.13. Tests create disposable local databases and communicate with the MCP server over pipes.

## License

[MIT](LICENSE) © sql-guard-lite contributors
