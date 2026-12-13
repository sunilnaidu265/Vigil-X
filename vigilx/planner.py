"""Planner — decides which hypotheses to run.

In this MVP the planner runs in deterministic *rule mode*: it selects hunts (optionally one by
id), checks telemetry availability up front, and orders them. An LLM planner can later replace
`select()` to generate/prioritise hypotheses — behind the same governance gates.
"""
from __future__ import annotations

from typing import List, Optional

from .connectors.base import Connector
from .hunts import Hunt, all_hunts, get_hunt


class Planner:
    def __init__(self, connector: Connector):
        self.connector = connector

    def select(self, only: Optional[str] = None) -> List[Hunt]:
        if only:
            h = get_hunt(only)
            return [h] if h else []
        # order: hunts whose telemetry is present first (actionable), then the rest (gaps)
        hunts = all_hunts()
        hunts.sort(key=lambda h: 0 if all(self.connector.available(d) for d in h.required_datasets) else 1)
        return hunts
