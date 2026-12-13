"""Environment graph, investigation graph, and the ATT&CK coverage ledger.

Backed by SQLite (stdlib). The *environment graph* records what exists and what telemetry we
have; the *investigation graph* records the hypothesis -> query -> finding lineage; the
*coverage ledger* tracks which techniques have been hunted and the outcome.
"""
from __future__ import annotations

import sqlite3
from typing import List, Optional, Tuple


class Store:
    def __init__(self, path: str = "out/vigilx.db"):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self._init()

    def _init(self) -> None:
        c = self.conn.cursor()
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY, name TEXT UNIQUE, kind TEXT, role TEXT, sensitivity TEXT
            );
            CREATE TABLE IF NOT EXISTS data_sources (
                id INTEGER PRIMARY KEY, name TEXT UNIQUE, available INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY, hunt_id TEXT, hypothesis TEXT, created TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY, finding_id TEXT UNIQUE, hunt_id TEXT,
                title TEXT, severity TEXT, status TEXT, technique TEXT
            );
            CREATE TABLE IF NOT EXISTS coverage (
                technique TEXT, asset TEXT, outcome TEXT, ts TEXT,
                PRIMARY KEY (technique, asset)
            );
            """
        )
        self.conn.commit()

    # --- environment graph ---
    def add_asset(self, name: str, kind: str, role: str = "", sensitivity: str = "") -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO assets(name, kind, role, sensitivity) VALUES (?,?,?,?)",
            (name, kind, role, sensitivity))
        self.conn.commit()

    def set_data_source(self, name: str, available: bool) -> None:
        self.conn.execute(
            "INSERT INTO data_sources(name, available) VALUES (?,?) "
            "ON CONFLICT(name) DO UPDATE SET available=excluded.available",
            (name, 1 if available else 0))
        self.conn.commit()

    def has_data_source(self, name: str) -> bool:
        row = self.conn.execute(
            "SELECT available FROM data_sources WHERE name=?", (name,)).fetchone()
        return bool(row and row["available"])

    # --- investigation graph ---
    def open_investigation(self, hunt_id: str, hypothesis: str, ts: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO investigations(hunt_id, hypothesis, created) VALUES (?,?,?)",
            (hunt_id, hypothesis, ts))
        self.conn.commit()
        return cur.lastrowid

    def record_finding(self, finding_id: str, hunt_id: str, title: str,
                       severity: str, status: str, technique: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO findings(finding_id, hunt_id, title, severity, status, technique) "
            "VALUES (?,?,?,?,?,?)",
            (finding_id, hunt_id, title, severity, status, technique))
        self.conn.commit()

    # --- coverage ledger ---
    def update_coverage(self, technique: str, asset: str, outcome: str, ts: str) -> None:
        self.conn.execute(
            "INSERT INTO coverage(technique, asset, outcome, ts) VALUES (?,?,?,?) "
            "ON CONFLICT(technique, asset) DO UPDATE SET outcome=excluded.outcome, ts=excluded.ts",
            (technique, asset, outcome, ts))
        self.conn.commit()

    def coverage_summary(self) -> List[Tuple[str, str, str]]:
        rows = self.conn.execute(
            "SELECT technique, asset, outcome FROM coverage ORDER BY technique").fetchall()
        return [(r["technique"], r["asset"], r["outcome"]) for r in rows]

    def close(self) -> None:
        self.conn.close()
