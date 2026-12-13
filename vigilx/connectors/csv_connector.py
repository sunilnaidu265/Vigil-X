"""A read-only CSV connector over a directory of sample telemetry.

Each ``*.csv`` in the data directory becomes a dataset named by its filename stem
(e.g. ``conn.csv`` -> dataset ``conn``). This stands in for a SIEM/EDR/data-lake connector
in the MVP so the whole loop runs offline.
"""
from __future__ import annotations

import csv
import glob
import os
from typing import Callable, Dict, List, Optional

from .base import Connector, Dataset, Row


class CsvConnector(Connector):
    name = "csv"

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self._cache: Dict[str, Dataset] = {}

    def datasets(self) -> List[str]:
        return sorted(
            os.path.splitext(os.path.basename(p))[0]
            for p in glob.glob(os.path.join(self.data_dir, "*.csv"))
        )

    def _load(self, dataset: str) -> Dataset:
        if dataset in self._cache:
            return self._cache[dataset]
        path = os.path.join(self.data_dir, dataset + ".csv")
        if not os.path.exists(path):
            raise FileNotFoundError(f"dataset '{dataset}' not found in {self.data_dir}")
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self._cache[dataset] = rows
        return rows

    def query(self, dataset: str, where: Optional[Callable[[Row], bool]] = None) -> Dataset:
        rows = self._load(dataset)
        if where is None:
            return list(rows)
        return [r for r in rows if where(r)]
