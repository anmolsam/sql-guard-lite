"""Immutable, schema-independent read policy."""

from __future__ import annotations

import json
from collections.abc import Collection
from dataclasses import dataclass, fields
from pathlib import Path

from .lexer import fold


def _names(value: object, key: str) -> frozenset[str]:
    if not isinstance(value, (list, tuple, set, frozenset)) or any(
        not isinstance(name, str) or not name or "\x00" in name for name in value
    ):
        raise ValueError(f"{key} must be a collection of nonempty names")
    return frozenset(fold(name) for name in value)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate policy key")
    return obj


@dataclass(frozen=True, slots=True)
class Policy:
    """Names are unqualified. An empty allowlist forbids every name."""

    allowed_tables: Collection[str] | None = None
    denied_tables: Collection[str] = frozenset()
    allowed_columns: Collection[str] | None = None
    denied_columns: Collection[str] = frozenset()
    allow_explain: bool = False
    max_joins: int = 4
    max_subquery_depth: int = 4
    max_rows: int = 100
    max_bytes: int = 1_048_576
    timeout_ms: int = 1_000

    def __post_init__(self) -> None:
        for key in (
            "allowed_tables",
            "allowed_columns",
            "denied_tables",
            "denied_columns",
        ):
            value = getattr(self, key)
            if value is not None or key.startswith("denied_"):
                object.__setattr__(self, key, _names(value, key))
        if not isinstance(self.allow_explain, bool):
            raise ValueError("allow_explain must be a boolean")
        for key in (
            "max_joins",
            "max_subquery_depth",
            "max_rows",
            "max_bytes",
            "timeout_ms",
        ):
            value = getattr(self, key)
            minimum = 0 if key in ("max_joins", "max_subquery_depth") else 1
            if type(value) is not int or not minimum <= value <= 2**31 - 1:
                raise ValueError(
                    f"{key} must be an integer from {minimum} to 2147483647"
                )

    @classmethod
    def from_json(cls, path: str | Path) -> Policy:
        data = json.loads(
            Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_keys
        )
        if not isinstance(data, dict) or data.keys() - {f.name for f in fields(cls)}:
            raise ValueError("Expected a JSON object with known policy keys")
        return cls(**data)

    @property
    def restricts_columns(self) -> bool:
        return self.allowed_columns is not None or bool(self.denied_columns)

    def permits_table(self, name: str) -> bool:
        name = fold(name)
        return (
            not name.startswith("pragma_")
            and name not in {"sqlite_dbpage", "sqlite_dbdata", "sqlite_dbptr"}
            and name not in self.denied_tables
            and (self.allowed_tables is None or name in self.allowed_tables)
        )

    def permits_column(self, name: str) -> bool:
        name = fold(name)
        return name not in self.denied_columns and (
            self.allowed_columns is None or name in self.allowed_columns
        )
