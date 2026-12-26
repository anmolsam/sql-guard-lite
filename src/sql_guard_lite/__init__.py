"""Read-only SQL policy and audited SQLite execution."""

from .audit import AuditError, read_audit
from .executor import ExecutionResult, SQLiteExecutor
from .guard import PolicyViolation, Verdict, check, rewrite
from .policy import Policy

__all__ = [
    "AuditError",
    "ExecutionResult",
    "Policy",
    "PolicyViolation",
    "SQLiteExecutor",
    "Verdict",
    "check",
    "read_audit",
    "rewrite",
]

__version__ = "0.1.0"
