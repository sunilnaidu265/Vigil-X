"""Engine — the hunt loop.

Wires the connector, governor, store, planner and worker together, runs the selected hunts,
renders a report per finding, and returns a run summary. This is the deterministic MVP of the
closed loop described in docs/DESIGN.md.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Optional

from .connectors import CsvConnector
from .governance import Governor
from .graphs import Store
from .models import Finding
from .planner import Planner
from .report import render_finding
from .worker import Worker


@dataclass
class RunResult:
    findings: List[Finding] = field(default_factory=list)
    reports: List[str] = field(default_factory=list)   # output file paths
    coverage: list = field(default_factory=list)
    budget: dict = field(default_factory=dict)
    proposals: list = field(default_factory=list)


class Engine:
    def __init__(self, data_dir: str = "data", out_dir: str = "out",
                 strict_masking: bool = True):
        self.data_dir = data_dir
        self.out_dir = out_dir
        os.makedirs(out_dir, exist_ok=True)
        self.connector = CsvConnector(data_dir)
        self.gov = Governor.default(out_dir=out_dir, strict_masking=strict_masking)
        self.store = Store(os.path.join(out_dir, "vigilx.db"))
        self.planner = Planner(self.connector)
        self.worker = Worker(self.connector, self.gov, self.store)
        # seed the environment graph: a dataset present == a data source available
        for ds in self.connector.datasets():
            self.store.set_data_source(ds, True)

    def run(self, only: Optional[str] = None, make_pdf: bool = False) -> RunResult:
        result = RunResult()
        for hunt in self.planner.select(only=only):
            for f in self.worker.run(hunt):
                result.findings.append(f)
                path = render_finding(f, self.out_dir, make_pdf=make_pdf)
                result.reports.append(path)
        result.coverage = self.store.coverage_summary()
        result.budget = self.gov.budget.spent
        result.proposals = self.gov.approvals.proposals
        self.store.close()
        return result
