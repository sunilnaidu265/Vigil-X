"""Worker — runs ONE hypothesis read-only and returns evidence-bound Findings.

Catches CoverageGap and turns missing telemetry into a coverage-gap Finding (a documented
assurance, not a silent skip). Updates the coverage ledger. Workers never change state.
"""
from __future__ import annotations

import time
from typing import List

from .connectors.base import Connector
from .governance import Governor
from .graphs import Store
from .hunts import CoverageGap, Hunt, HuntContext
from .models import Finding


class Worker:
    def __init__(self, connector: Connector, governor: Governor, store: Store):
        self.connector = connector
        self.gov = governor
        self.store = store

    def run(self, hunt: Hunt) -> List[Finding]:
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.store.open_investigation(hunt.id, hunt.hypothesis, ts)
        self.gov.audit.record("worker", "hunt.start", {"hunt": hunt.id})
        ctx = HuntContext(self.connector, self.gov)
        try:
            findings = hunt.hunt(ctx)
        except CoverageGap as gap:
            self.gov.audit.record("worker", "coverage.gap",
                                  {"hunt": hunt.id, "dataset": gap.dataset})
            f = self._coverage_gap_finding(hunt, gap)
            self.store.update_coverage(hunt.primary_attack.split(" ")[0], "ALL", "no-data", ts)
            self.store.record_finding(f.id, hunt.id, f.title, f.severity, f.status,
                                      hunt.primary_attack.split(" ")[0])
            return [f]

        for f in findings:
            outcome = "vulnerable" if f.status in ("Escalated", "Open") else "clean"
            self.store.update_coverage(f.primary_attack.split(" ")[0] or hunt.id,
                                       f.affected_asset or "ALL", outcome, ts)
            self.store.record_finding(f.id, hunt.id, f.title, f.severity, f.status,
                                      f.primary_attack.split(" ")[0])
            # escalations are PROPOSED for a human — never auto-actioned
            if f.status == "Escalated":
                self.gov.approvals.propose("isolate_host", f.affected_asset,
                                           f"finding {f.id}: {f.title}")
        if not findings:
            self.store.update_coverage(hunt.primary_attack.split(" ")[0] or hunt.id,
                                       "ALL", "clean", ts)
            self.gov.audit.record("worker", "hunt.clean", {"hunt": hunt.id})
        return findings

    def _coverage_gap_finding(self, hunt: Hunt, gap: CoverageGap) -> Finding:
        return Finding(
            id=f"VX-GAP-{hunt.id.upper()}",
            title=f"Coverage gap: no telemetry for '{hunt.title}'",
            severity="Medium", confidence="High", status="Coverage-Gap",
            hypothesis=hunt.hypothesis, hunt_id=hunt.id, primary_attack=hunt.primary_attack,
            summary=(f"The hunt for '{hunt.title}' could not run because the required data source "
                     f"'{gap.dataset}' is not available. This blind spot is itself a finding: "
                     f"onboard the '{gap.dataset}' source to gain visibility for "
                     f"{hunt.primary_attack}."),
            recommendations=[("Short-term",
                              f"Onboard / enable the '{gap.dataset}' data source and re-run this hunt.")],
            provenance={"Required dataset": gap.dataset, "Outcome": "coverage gap"},
        )
