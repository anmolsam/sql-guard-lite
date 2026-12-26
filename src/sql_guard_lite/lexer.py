"""SQLite-style tokens with character offsets into the original statement."""

from __future__ import annotations

import re
import string
from dataclasses import dataclass
from enum import Enum

MAX_SQL_BYTES = 131_072
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_WORD = re.compile(r"[a-zA-Z_\x80-\U0010ffff][a-zA-Z0-9_$\x80-\U0010ffff]*")
_NUMBER = re.compile(
    r"0[xX][0-9A-Fa-f]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
)
_OPERATOR = re.compile(r"->>|->|\|\||<<|>>|<=|>=|==|!=|<>|[();,.+*/%~|&=<>-]")


class SQLSyntaxError(ValueError):
    """Malformed SQL or a construct outside the supported grammar."""


def fold(name: str) -> str:
    """SQLite folds ASCII letters only, including in quoted identifiers."""
    return name.translate(_ASCII_LOWER)


class TokenKind(str, Enum):
    WORD = "word"
    IDENTIFIER = "identifier"
    STRING = "string"
    BLOB = "blob"
    NUMBER = "number"
    SYMBOL = "symbol"


@dataclass(frozen=True, slots=True)
class Token:
    kind: TokenKind
    text: str
    start: int
    end: int

    @property
    def keyword(self) -> str:
        if self.kind == TokenKind.WORD and self.text.isascii():
            return self.text.upper()
        return ""

    @property
    def value(self) -> str:
        if self.kind in (TokenKind.STRING, TokenKind.IDENTIFIER):
            quote = self.text[-1]
            return self.text[1:-1].replace(quote * 2, quote)
        return self.text


def _quoted_end(sql: str, start: int) -> int:
    opening = sql[start]
    closing = "]" if opening == "[" else opening
    pos = start + 1
    while True:
        pos = sql.find(closing, pos)
        if pos == -1:
            raise SQLSyntaxError("Unterminated quoted value")
        pos += 1
        # SQLite escapes a quote by doubling it. Backslashes are ordinary data.
        if opening == "[" or not sql.startswith(closing, pos):
            return pos
        pos += 1


def _comment_end(sql: str, start: int) -> tuple[int, bool]:
    depth = 1
    nested = False
    pos = start + 2
    while pos < len(sql):
        if sql.startswith("/*", pos):
            depth += 1
            nested = True
            pos += 2
        elif sql.startswith("*/", pos):
            depth -= 1
            pos += 2
            if depth == 0:
                return pos, nested
        else:
            pos += 1
    raise SQLSyntaxError("Unterminated block comment")


def scan(sql: str) -> tuple[list[Token], str]:
    """Also return executable text, blanking nested comments SQLite cannot parse."""
    if (
        len(sql) > MAX_SQL_BYTES
        or len(sql.encode("utf-8", "surrogatepass")) > MAX_SQL_BYTES
    ):
        raise SQLSyntaxError("SQL exceeds the input size limit")
    if "\x00" in sql or re.search(r"[\ud800-\udfff]", sql):
        raise SQLSyntaxError("Invalid character in SQL")
    if "\ufeff" in sql[1:]:
        raise SQLSyntaxError("Unexpected byte order mark")

    tokens: list[Token] = []
    clean: list[str] = []
    copied = 0
    pos = int(sql.startswith("\ufeff"))
    while pos < len(sql):
        ch = sql[pos]
        if ch in " \t\n\r\f":
            pos += 1
            continue
        if sql.startswith("--", pos):
            newline = sql.find("\n", pos + 2)
            pos = len(sql) if newline < 0 else newline + 1
            continue
        if sql.startswith("/*", pos):
            end, nested = _comment_end(sql, pos)
            if nested:
                clean.extend((sql[copied:pos], " " * (end - pos)))
                copied = end
            pos = end
            continue

        start = pos
        if ch in "'\"`[":
            pos = _quoted_end(sql, start)
            kind = TokenKind.STRING if ch == "'" else TokenKind.IDENTIFIER
        elif ch in "xX" and sql.startswith("'", start + 1):
            pos = _quoted_end(sql, start + 1)
            if not re.fullmatch(r"(?:[a-fA-F0-9]{2})*", sql[start + 2 : pos - 1]):
                raise SQLSyntaxError("Invalid blob literal")
            kind = TokenKind.BLOB
        elif match := _WORD.match(sql, pos):
            pos = match.end()
            kind = TokenKind.WORD
        elif match := _NUMBER.match(sql, pos):
            pos = match.end()
            kind = TokenKind.NUMBER
        elif match := _OPERATOR.match(sql, pos):
            pos = match.end()
            kind = TokenKind.SYMBOL
        else:
            raise SQLSyntaxError(
                f"Unsupported character or parameter at position {pos}"
            )
        tokens.append(Token(kind, sql[start:pos], start, pos))

    if clean:
        clean.append(sql[copied:])
        return tokens, "".join(clean)
    return tokens, sql


def tokenize(sql: str) -> list[Token]:
    """Tokenize without treating whitespace or comment contents as SQL."""
    return scan(sql)[0]
