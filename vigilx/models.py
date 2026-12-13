"""Core data models for Vigil-X findings.

Everything a report needs is captured on the Finding dataclass. Workers build these;
report.py renders them. Keeping this as plain dataclasses (stdlib) keeps the MVP
dependency-free and easy to serialize.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class TimelineEvent:
    time: str          # UTC ISO-8601, e.g. "2026-12-13T04:00:11Z"
    delta: str         # relative, e.g. "+0s"
    phase: str         # e.g. "③ Command & Control"
    event: str


@dataclass
class EvidenceRow:
    """One cited raw record behind a finding (verified = cited, not asserted)."""
    fields: dict       # arbitrary key/value from the source event
    source: str = ""   # e.g. "Security 4769" / "Zeek conn.log"


@dataclass
class CommandLine:
    time: str
    process: str
    cmdline_masked: str
    why_flagged: str
    attack: str        # ATT&CK id(s)


@dataclass
class DecodedPayload:
    encoded: str       # truncated + as-seen
    decoded: str       # defanged
    steps: List[str] = field(default_factory=list)
    yields: str = ""   # what it reveals (new IOC / TTP)
    evidence_ref: str = ""


@dataclass
class IOC:
    type: str
    indicator_masked: str
    context: str = ""


@dataclass
class TechniqueMap:
    tactic: str
    technique: str
    id: str
    evidence: str


@dataclass
class Finding:
    id: str
    title: str
    severity: str = "Medium"           # Low | Medium | High | Critical
    confidence: str = "Medium"         # Low | Medium | High
    status: str = "Open"               # Open | Escalated | Benign | Coverage-Gap
    hypothesis: str = ""
    hunt_id: str = ""
    primary_attack: str = ""           # "T1071.001 — Web Protocols"
    observed_window: str = ""
    affected_asset: str = ""
    affected_user: str = ""
    data_sources: str = ""

    summary: str = ""
    timeline: List[TimelineEvent] = field(default_factory=list)
    evidence: List[EvidenceRow] = field(default_factory=list)
    techniques: List[TechniqueMap] = field(default_factory=list)
    heat: List[Tuple[str, str, bool]] = field(default_factory=list)  # (tactic, id, observed)
    command_lines: List[CommandLine] = field(default_factory=list)
    decoded: List[DecodedPayload] = field(default_factory=list)
    iocs: List[IOC] = field(default_factory=list)
    recommendations: List[Tuple[str, str]] = field(default_factory=list)  # (priority, action)
    sigma: str = ""
    provenance: dict = field(default_factory=dict)

    # optional, data-driven beacon chart
    beacon_times: List[str] = field(default_factory=list)   # UTC ISO strings
    periodicity: dict = field(default_factory=dict)         # interval/jitter/count/mad/size

    @property
    def kpis(self) -> List[Tuple[str, str]]:
        first = self.beacon_times[0][11:20] if self.beacon_times else (
            self.observed_window[11:20] if len(self.observed_window) > 20 else "—")
        return [
            ("Severity", self.severity),
            ("Confidence", self.confidence),
            ("Primary ATT&CK", self.primary_attack.split(" ")[0] if self.primary_attack else "—"),
            ("Status", self.status),
            ("First seen (UTC)", first),
        ]
