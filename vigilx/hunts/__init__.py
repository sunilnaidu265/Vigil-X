"""Hypothesis library + hunt execution context.

Each hunt is a small, testable unit: a hypothesis, the datasets it needs, its primary ATT&CK
technique, and a `hunt(ctx)` method that runs READ-ONLY queries and returns evidence-bound
Findings. If a required dataset is missing, the hunt raises CoverageGap and the worker turns
that into a coverage-gap finding (missing telemetry is itself a result).
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional, Type

from ..connectors.base import Connector, Row
from ..governance import Governor
from ..models import Finding


class CoverageGap(Exception):
    def __init__(self, dataset: str):
        super().__init__(f"required dataset '{dataset}' not available")
        self.dataset = dataset


class HuntContext:
    """Everything a hunt may touch — always through the governance brakes."""

    def __init__(self, connector: Connector, governor: Governor):
        self.connector = connector
        self.gov = governor

    def query(self, dataset: str, where: Optional[Callable[[Row], bool]] = None) -> List[Row]:
        self.gov.read_only.check("query")
        if not self.connector.available(dataset):
            raise CoverageGap(dataset)
        rows = self.connector.query(dataset, where)
        self.gov.budget.charge(len(rows))
        self.gov.audit.record("worker", "query", {"dataset": dataset, "rows": len(rows)})
        return rows

    @property
    def masker(self):
        return self.gov.redactor.masker


class Hunt:
    id: str = "hunt"
    title: str = "Hunt"
    hypothesis: str = ""
    required_datasets: List[str] = []
    primary_attack: str = ""

    def hunt(self, ctx: HuntContext) -> List[Finding]:
        raise NotImplementedError


_REGISTRY: Dict[str, Type[Hunt]] = {}


def register(cls: Type[Hunt]) -> Type[Hunt]:
    _REGISTRY[cls.id] = cls
    return cls


def all_hunts() -> List[Hunt]:
    return [cls() for cls in _REGISTRY.values()]


def get_hunt(hunt_id: str) -> Optional[Hunt]:
    cls = _REGISTRY.get(hunt_id)
    return cls() if cls else None


# import hunts so they self-register
from . import beaconing  # noqa: E402,F401
from . import kerberoasting  # noqa: E402,F401
