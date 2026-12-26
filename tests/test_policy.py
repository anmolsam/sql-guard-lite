from __future__ import annotations

import json
from pathlib import Path

import pytest

from sql_guard_lite import Policy, check


def test_policy_loads_and_freezes_names(tmp_path: Path) -> None:
    file = tmp_path / "policy.json"
    file.write_text(
        json.dumps(
            {
                "allowed_tables": ["People", "Orders"],
                "denied_tables": ["ORDERS"],
                "allowed_columns": ["ID", "Email"],
                "denied_columns": ["EMAIL"],
                "max_rows": 8,
                "max_joins": 0,
                "max_subquery_depth": 1,
                "timeout_ms": 100,
                "max_bytes": 256,
                "allow_explain": True,
            }
        ),
        encoding="utf-8",
    )
    policy = Policy.from_json(file)
    assert policy.allowed_tables == {"people", "orders"}
    assert policy.permits_table("PEOPLE")
    assert not policy.permits_table("other")
    assert not policy.permits_table("orders")
    assert policy.permits_column("id")
    assert not policy.permits_column("email")
    assert not policy.permits_column("phone")
    assert check("EXPLAIN QUERY PLAN SELECT id FROM people", policy).allowed
    assert check("SELECT 1", policy).rewritten_sql == "SELECT 1 LIMIT 8"


def test_policy_does_not_share_mutable_collections() -> None:
    names = ["people"]
    policy = Policy(allowed_tables=names)
    names.append("private")
    assert not policy.permits_table("private")


@pytest.mark.parametrize(
    "contents",
    [
        "{",
        "[]",
        "null",
        '{"unknown":1}',
        '{"allowed_tables":["people"],"allowed_tables":null}',
        '{"denied_tables":null}',
        '{"allowed_tables":true}',
        '{"denied_columns":"email"}',
        '{"denied_columns":[""]}',
        '{"denied_tables":[null]}',
        '{"allowed_tables":[3]}',
        '{"allowed_columns":{"people":["id"]}}',
        '{"max_rows":0}',
        '{"max_rows":true}',
        '{"max_rows":2.5}',
        '{"max_bytes":"20"}',
        '{"max_bytes":-1}',
        '{"max_joins":-1}',
        '{"max_subquery_depth":-1}',
        '{"allow_explain":"false"}',
        '{"timeout_ms":0}',
        '{"timeout_ms":2147483648}',
    ],
)
def test_policy_fails_closed_on_misconfiguration(contents: str, tmp_path: Path) -> None:
    file = tmp_path / "policy.json"
    file.write_text(contents, encoding="utf-8")
    with pytest.raises(ValueError):
        Policy.from_json(file)


def test_empty_allowlist_denies_every_name() -> None:
    policy = Policy(allowed_tables=[], allowed_columns=[])
    assert not check("SELECT * FROM t", policy).allowed
    assert not check("SELECT count(*) FROM t", policy).allowed
    assert not check("SELECT x", policy).allowed
    assert check("SELECT 1", policy).allowed


def test_sqlite_identifier_comparison_is_ascii_only() -> None:
    policy = Policy(allowed_tables=["sales"], allowed_columns=["name"])
    assert check('SELECT "NAME" FROM "SALES"', policy).allowed
    assert not check('SELECT "NAME" FROM "ſales"', policy).allowed
    assert not check('SELECT "nаme" FROM "sales"', policy).allowed
