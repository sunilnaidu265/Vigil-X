"""Governance — the brakes.

These enforce the Vigil-X safety principles in code:
  * ReadOnlyGuard   — refuse any non-read operation (defence in depth; connectors are read-only).
  * QueryBudget     — cap queries/rows per hunt so the data platform is never hammered.
  * PIIRedactor     — apply the masking policy to anything leaving for a shareable report.
  * ApprovalGate    — state-changing actions are PROPOSED, never executed automatically.
  * AuditLog        — append-only JSONL record of every action (who/what/when/why).
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import List

from .masking import Masker


class ReadOnlyError(RuntimeError):
    pass


class BudgetExceeded(RuntimeError):
    pass


class ReadOnlyGuard:
    """Only 'read'/'query' operations are permitted. Anything else raises."""
    ALLOWED = {"read", "query", "list", "get"}

    def check(self, operation: str) -> None:
        if operation.lower() not in self.ALLOWED:
            raise ReadOnlyError(
                f"operation '{operation}' is not read-only; Vigil-X never changes state autonomously"
            )


@dataclass
class QueryBudget:
    max_queries: int = 200
    max_rows: int = 2_000_000
    _queries: int = 0
    _rows: int = 0

    def charge(self, rows: int) -> None:
        self._queries += 1
        self._rows += rows
        if self._queries > self.max_queries:
            raise BudgetExceeded(f"query budget exceeded ({self._queries} > {self.max_queries})")
        if self._rows > self.max_rows:
            raise BudgetExceeded(f"row budget exceeded ({self._rows} > {self.max_rows})")

    @property
    def spent(self) -> dict:
        return {"queries": self._queries, "rows": self._rows}


class PIIRedactor:
    """Wraps the Masker; one place to flip internal vs external strictness."""
    def __init__(self, strict: bool = True):
        self.masker = Masker(strict=strict)


class ApprovalGate:
    """State-changing actions are collected as PROPOSALS for a human to approve."""
    def __init__(self):
        self.proposals: List[dict] = []

    def propose(self, action: str, target: str, reason: str) -> None:
        self.proposals.append({"action": action, "target": target, "reason": reason,
                               "decided_by": "pending-human"})


class AuditLog:
    """Append-only JSONL audit trail."""
    def __init__(self, path: str = "out/audit.jsonl"):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def record(self, actor: str, action: str, detail: dict) -> None:
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "actor": actor, "action": action, "detail": detail}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


@dataclass
class Governor:
    """Bundle handed to workers so every step passes through the brakes."""
    read_only: ReadOnlyGuard
    budget: QueryBudget
    redactor: PIIRedactor
    approvals: ApprovalGate
    audit: AuditLog

    @classmethod
    def default(cls, out_dir: str = "out", strict_masking: bool = True) -> "Governor":
        return cls(
            read_only=ReadOnlyGuard(),
            budget=QueryBudget(),
            redactor=PIIRedactor(strict=strict_masking),
            approvals=ApprovalGate(),
            audit=AuditLog(os.path.join(out_dir, "audit.jsonl")),
        )
