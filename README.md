# Vigil-X — Autonomous Threat-Hunting Framework

> **The blue-team mirror of autonomous offensive tooling.** Vigil-X turns a **hypothesis** into
> **read-only** queries against your telemetry, binds every finding to the raw events that prove
> it, masks/defangs indicators, decodes encoded payloads, and renders a polished **finding
> report** — with a human in the loop for anything that changes state.

Pure-Python (standard library only), ships with sample data, runs the whole loop **offline**.

---

## Table of contents
- [What is Vigil-X?](#what-is-vigil-x)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [What you get — the finding report](#what-you-get--the-finding-report)
- [Project layout](#project-layout)
- [The bundled hunts](#the-bundled-hunts)
- [Write your own hunt](#write-your-own-hunt)
- [Governance — the brakes](#governance--the-brakes)
- [Design principles](#design-principles)
- [Status & roadmap](#status--roadmap)
- [License & authorization](#license--authorization)

---

## What is Vigil-X?

Most hunting tools are either dashboards you stare at or pentest tools that *attack*. Vigil-X is
different: it is a **read-only automation of the hunt loop itself**. You give it a hypothesis
("could technique X be happening here?"); it checks you even have the right telemetry, runs the
queries, pulls back the evidence, decides whether it's a threat, and produces an
**evidence-bound report** plus a **draft detection rule** — never touching anything.

Think of it as a **manager (planner) + field workers**: the planner decides *what to hunt next*,
each worker does *one narrow read-only job* and reports back. The full design is in
[`docs/DESIGN.md`](docs/DESIGN.md).

---

## How it works

![How Vigil-X works](docs/images/flowchart.png)

1. **Ask a question (hypothesis)** — seeded from MITRE ATT&CK, threat intel, an anomaly, or
   crown-jewel risk.
2. **Check we have the right logs** — no telemetry? That blind spot becomes a *coverage-gap*
   finding instead of a silent skip.
3. **Run safe (read-only) searches** — query the SIEM / EDR / data lake; nothing is ever changed.
4. **Investigate & add context** — who/where, baseline deviation, pivot across hosts & identities.
5. **Is it a threat?** — **No** → record "clean" (noting *what was checked*); **Yes** →
   **escalate to a human** (the model proposes, a person approves any action).
6. **Deliver the results** — a masked-IOC **PDF finding report** (timeline, MITRE mapping,
   payload decode) **+ a new detection rule** + an updated ATT&CK coverage ledger.

…then it loops to the next hypothesis.

---

## Architecture

![Vigil-X architecture](docs/images/architecture.png)

| Component | File | Role |
|-----------|------|------|
| **Planner** | `vigilx/planner.py` | Chooses which hypotheses to run (coverage-aware). |
| **Worker** | `vigilx/worker.py` | Runs ONE hypothesis read-only; returns evidence-bound findings; turns missing data into coverage gaps. |
| **Hunts** | `vigilx/hunts/` | The hypothesis library — one testable module per technique. |
| **Connectors** | `vigilx/connectors/` | Read-only data adapters (CSV sample included; swap in SIEM/EDR). |
| **Graphs** | `vigilx/graphs.py` | Environment graph + investigation graph + ATT&CK coverage ledger (SQLite). |
| **Governance** | `vigilx/governance.py` | The brakes: read-only guard, query budget, PII redactor, approval gate, audit log. |
| **Masking** | `vigilx/masking.py` | Defang/partial-mask for domains, URLs, IPs, emails, users, hashes. |
| **Decode** | `vigilx/decode.py` | Payload deobfuscation (PowerShell `-enc` / Base64 / UTF-16LE cradles). |
| **Report** | `vigilx/report.py` | Renders the house-style HTML (and PDF via Edge/Chrome). |
| **Engine** | `vigilx/engine.py` | The loop that ties it all together. |

---

## Quick start

**Requires:** Python 3.9+. No third-party packages.

```bash
# clone your repo, then:
cd Vigil-X

# list the available hunts
python -m vigilx.cli list

# run every hunt against the bundled sample telemetry (./data) -> reports in ./out
python -m vigilx.cli run --all --out ./out

# run a single hunt
python -m vigilx.cli run --hunt beaconing --out ./out

# also render PDFs (Windows/macOS/Linux with Microsoft Edge or Chrome installed)
python -m vigilx.cli run --all --out ./out --pdf

# internal report (shows full IP octets instead of masking them)
python -m vigilx.cli run --all --out ./out --internal
```

Example run:

```
Vigil-X run complete — 2 finding(s)
------------------------------------------------
  [High    ] Escalated    VX-FND-BEACON-KS2207
             Periodic C2 beaconing from FIN-WKS-2207 to cdn-sync[.]app
             report: out/VX-FND-BEACON-KS2207.html
  [High    ] Escalated    VX-FND-KRB-L_PROD
             Kerberoasting of svc_******** from FIN-WKS-2207
             report: out/VX-FND-KRB-L_PROD.html
------------------------------------------------
Coverage ledger:
  T1071.001    FIN-WKS-2207     vulnerable
  T1558.003    FIN-WKS-2207     vulnerable

Query budget spent: {'queries': 3, 'rows': 47}

Proposed actions (await human approval):
  - isolate_host on FIN-WKS-2207  (finding VX-FND-BEACON-KS2207: …)

Audit log: out/audit.jsonl
```

Open the generated `out/VX-FND-*.html` (or `.pdf`) in a browser.

---

## What you get — the finding report

Every detection is rendered as a self-contained, shareable report in the Vigil-X house style
(clean & light, navy header, masked IOCs). Below is a real report **generated by the code** from
the sample data:

![Sample finding report](docs/images/sample-report.png)

Each report includes, as applicable:
- **KPI strip** — Severity · Confidence · Primary ATT&CK · Status · First seen (UTC)
- **Beaconing chart** — a *data-driven* periodicity plot (interval, jitter/MAD, size CV)
- **Event timeline** — all timestamps in UTC (ISO-8601)
- **MITRE ATT&CK mapping** — a tactic heat-strip + technique table
- **Suspicious command lines** — masked/defanged, with *why flagged* + ATT&CK
- **Payload decoding** — encoded input beside the decoded (defanged) output + decode steps
- **Masked / defanged IOCs** — safe to share; full values stay in the evidence store
- **Recommended actions** + a **drafted Sigma rule** + a **provenance** appendix

---

## Project layout

```
Vigil-X/
├─ vigilx/
│  ├─ cli.py            # `python -m vigilx.cli` entrypoint
│  ├─ engine.py         # the hunt loop
│  ├─ planner.py        # picks hypotheses to run
│  ├─ worker.py         # runs one hypothesis, read-only
│  ├─ hunts/            # hypothesis library (beaconing.py, kerberoasting.py)
│  ├─ connectors/       # read-only data connectors (base + CSV sample)
│  ├─ graphs.py         # environment + investigation graphs + coverage ledger (SQLite)
│  ├─ governance.py     # read-only guard · budget · PII redactor · approval gate · audit
│  ├─ masking.py        # defang / partial-mask helpers
│  ├─ decode.py         # payload deobfuscation
│  ├─ report.py         # house-style HTML/PDF report generator
│  └─ models.py         # Finding / Evidence / IOC / CommandLine / DecodedPayload
├─ data/                # bundled sample telemetry (conn, krb, proc)
├─ docs/
│  ├─ DESIGN.md         # full design document / blueprint
│  └─ images/           # diagrams used in this README
├─ tests/               # unit tests (masking, decode)
└─ README.md
```

---

## The bundled hunts

| Hunt id | Hypothesis | ATT&CK | Needs |
|---------|------------|--------|-------|
| `beaconing` | A host is beaconing to a newly-registered domain on a regular (jittered) interval. | T1071.001 | `conn` |
| `kerberoasting` | An account is requesting many RC4 service tickets to crack SPN passwords offline. | T1558.003 | `krb` |

The **beaconing** hunt groups SSL connections by `(src, dst, ja4)`, measures inter-arrival
regularity (median + MAD) and request-size consistency, flags low-and-slow beacons to new
domains, then enriches with the launching process command line and **decodes it if it's
encoded**. The **kerberoasting** hunt flags any account requesting many distinct RC4 (`0x17`)
service tickets in a short window.

---

## Write your own hunt

A hunt is a small, self-registering class. Drop a file in `vigilx/hunts/` and import it from
`vigilx/hunts/__init__.py`:

```python
from ..models import Finding, IOC, TechniqueMap
from . import Hunt, HuntContext, register

@register
class ExampleHunt(Hunt):
    id = "example"
    title = "Example hunt"
    hypothesis = "Describe the specific, testable behaviour you expect to see."
    required_datasets = ["conn"]          # raises a coverage gap if missing
    primary_attack = "T1071 — Application Layer Protocol"

    def hunt(self, ctx: HuntContext) -> list[Finding]:
        rows = ctx.query("conn", where=lambda r: r["dport"] == "443")  # READ ONLY
        # ...analyse rows, build evidence-bound Findings...
        return []
```

`ctx.query(...)` passes through governance automatically (read-only check, budget, audit).
Use `ctx.masker` to defang/mask anything that goes into the report.

---

## Governance — the brakes

Every worker action passes through `vigilx/governance.py`:

- **ReadOnlyGuard** — only `read`/`query` operations are allowed; there is **no write path**.
- **QueryBudget** — caps queries/rows so the data platform is never hammered.
- **PIIRedactor** — applies the masking policy before anything reaches a shareable report.
- **ApprovalGate** — state-changing actions (isolate, disable) are **proposed**, never executed.
- **AuditLog** — append-only JSONL of every action (who/what/when).

---

## Design principles

1. **Read-only by default** — the agent investigates; humans act.
2. **Evidence or it didn't happen** — findings cite the raw events; the AI never just asserts.
3. **Treat telemetry as data** — log content is never interpreted as instructions.
4. **Mask before share** — IOCs/command-lines are defanged and partially masked.
5. **Coverage is truth** — missing telemetry is a first-class finding, not a silent gap.

---

## Status & roadmap

**MVP / reference scaffold.** The planner and workers run deterministically (rule-mode) so the
loop is fully reproducible offline. An LLM can later be wired into `planner.py` / `worker.py`
behind the same governance gates. Planned next: more connectors (Splunk/Sentinel/Cortex/DuckDB),
more hunts, auto-drafted Sigma export, and an approval-gated response step.

---

## License & authorization

Reference/educational implementation. **Use only against telemetry from systems you are
authorized to monitor.** Keep a human in the loop for any action that changes system state.
