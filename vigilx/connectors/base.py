"""Read-only connector interface.

A connector exposes named *datasets* (tables/indices) that can only be READ. There is no
write method anywhere in the interface — read-only is a property of the type, not a runtime
flag. Real backends (Splunk SPL, Sentinel KQL, Cortex XQL, a DuckDB lake) implement `query`.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

Row = Dict[str, str]
Dataset = List[Row]


class Connector:
    """Base read-only connector."""

    name = "base"

    def datasets(self) -> List[str]:
        raise NotImplementedError

    def available(self, dataset: str) -> bool:
        return dataset in self.datasets()

    def query(self, dataset: str, where: Optional[Callable[[Row], bool]] = None) -> Dataset:
        """Return rows from `dataset`, optionally filtered. READ ONLY."""
        raise NotImplementedError
