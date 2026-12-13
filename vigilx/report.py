"""Report generator — renders a Finding to the Vigil-X house-style HTML (and optional PDF).

House style (see docs/DESIGN.md): clean & light, navy header band + bold VIGIL-X wordmark,
blue accents, KPI strip, light figures with captions, masked IOCs, a two-pane payload-decode
block (amber encoded / green decoded), and a formal footer. Timestamps are UTC.
"""
from __future__ import annotations

import html
import os
import shutil
import subprocess
import time
from datetime import datetime
from typing import List

from .models import Finding

CSS = """
*{box-sizing:border-box;-webkit-print-color-adjust:exact;print-color-adjust:exact;}
body{font-family:'Segoe UI',Calibri,Arial,sans-serif;font-size:9.8pt;margin:0;line-height:1.5;color:#1f2d3d;background:#fff;}
.brandbar{display:flex;align-items:center;gap:16px;padding:16px 22px;border-radius:10px;background:linear-gradient(135deg,#143b66,#0f2f53);color:#fff;}
.brandbar .big{font-size:26pt;font-weight:800;letter-spacing:1px;line-height:1;}
.brandbar .big span{color:#54b4f0;}
.brandbar .tag{font-size:8pt;color:#b7cde4;margin-top:5px;letter-spacing:2.5px;text-transform:uppercase;}
.brandbar .meta{margin-left:auto;text-align:right;font-size:8pt;color:#c4d7ea;line-height:1.8;white-space:nowrap;}
.brandbar .meta b{color:#fff;font-weight:600;}
.classbar{margin-top:8px;display:flex;justify-content:space-between;padding:5px 14px;border-radius:6px;font-size:7.8pt;letter-spacing:1.2px;text-transform:uppercase;color:#51657a;background:#eef3f9;border:1px solid #dce4ee;}
.classbar .dot{color:#d64545;font-weight:700;}
h1{font-size:15pt;color:#143b66;margin:16px 0 10px;font-weight:700;}
.kpis{display:flex;gap:10px;margin:0 0 8px;}
.kpi{flex:1 1 0;border:1px solid #dce4ee;border-top:3px solid #2b82d4;border-radius:8px;padding:9px 12px;background:#fbfdff;}
.kpi .l{font-size:7pt;letter-spacing:1.1px;text-transform:uppercase;color:#7688a0;}
.kpi .v{font-size:11.5pt;font-weight:700;color:#143b66;margin-top:3px;}
.kpi .v.red{color:#cf2f2f;}.kpi .v.blue{color:#1f6fb2;}
h2{font-size:11pt;color:#143b66;margin:20px 0 8px;padding:7px 13px;border-radius:7px;font-weight:700;background:#eaf2fb;border-left:4px solid #2b82d4;page-break-after:avoid;}
p{margin:7px 1px;}strong{color:#143b66;}
table{border-collapse:separate;border-spacing:0;width:100%;margin:9px 0;font-size:8.8pt;border:1px solid #dce4ee;border-radius:9px;overflow:hidden;page-break-inside:avoid;}
th{background:#143b66;color:#fff;text-align:left;padding:8px 11px;font-weight:600;}
td{border-top:1px solid #e4eaf2;padding:7px 11px;vertical-align:top;color:#273646;}
tbody tr:nth-child(even) td{background:#f5f8fc;}
.kv td:first-child{background:#eef3f9;font-weight:600;width:28%;color:#143b66;}
.mono{font-family:'Cascadia Code',Consolas,monospace;color:#1a4e86;}
pre{background:#f5f8fc;color:#1f2d3d;padding:12px 14px;border-radius:8px;border:1px solid #dce4ee;border-left:4px solid #2b82d4;font-family:'Cascadia Code',Consolas,monospace;font-size:8pt;line-height:1.45;white-space:pre-wrap;word-break:break-all;}
.fig{border:1px solid #dce4ee;border-radius:10px;padding:13px 15px 9px;margin:10px 0;background:#fbfdff;page-break-inside:avoid;}
.figtitle{font-size:9pt;font-weight:700;color:#143b66;margin-bottom:7px;}
.figcap{font-size:7.9pt;color:#6b7c90;font-style:italic;margin-top:8px;text-align:center;}
.redact{background:#fff7e6;border:1px solid #f3d699;border-radius:8px;padding:9px 12px;font-size:8.4pt;color:#7a5a12;margin:8px 0;}
.heat{display:flex;gap:5px;flex-wrap:wrap;margin:8px 0;}
.cell{flex:1 1 0;min-width:78px;border-radius:7px;padding:8px 6px;font-size:7.4pt;text-align:center;background:#f1f5f9;color:#8294a7;border:1px solid #e0e7f0;}
.cell.on{background:#1f6fb2;color:#fff;font-weight:700;border-color:#1f6fb2;}
.cell .tid{display:block;font-size:7pt;opacity:.9;margin-top:3px;}
.decode{display:flex;gap:10px;margin:8px 0;}
.decbox{flex:1 1 0;border:1px solid #dce4ee;border-radius:8px;overflow:hidden;}
.decbox .hd{font-size:7.6pt;font-weight:700;letter-spacing:.6px;text-transform:uppercase;padding:5px 10px;color:#fff;}
.decbox.enc .hd{background:#8a5a12;}.decbox.dec .hd{background:#2e8b57;}
.decbox pre{margin:0;border:none;border-radius:0;border-left:none;background:#f7fafd;}
.steps{background:#eef3f9;border:1px solid #dce4ee;border-radius:8px;padding:8px 12px;font-size:8.3pt;margin:8px 0;color:#334;}
.steps b{color:#143b66;}
.foot{margin-top:18px;border-top:1px solid #dce4ee;padding-top:10px;font-size:7.5pt;color:#7688a0;line-height:1.6;}
.foot b{color:#143b66;}
"""

ALL_TACTICS = ["Initial Access", "Execution", "Persistence", "Priv Esc", "Defense Evasion",
               "Cred Access", "Discovery", "Lateral", "C2", "Exfil"]


def _esc(s) -> str:
    return html.escape(str(s), quote=False)


def _beacon_svg(times: List[str], period: dict) -> str:
    """Render a data-driven beacon-periodicity chart from real timestamps."""
    if len(times) < 2:
        return ""
    import calendar
    def ep(t):  # parse as UTC (timezone-safe, no local-time round-trip)
        return calendar.timegm(datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").timetuple())
    xs0, xs1 = ep(times[0]), ep(times[-1])
    span = max(1.0, xs1 - xs0)
    ticks = []
    for t in times:
        x = 70 + (ep(t) - xs0) / span * 895
        ticks.append(
            f'<line x1="{x:.1f}" y1="150" x2="{x:.1f}" y2="84" stroke="#1f6fb2" stroke-width="2"/>'
            f'<circle cx="{x:.1f}" cy="84" r="3.3" fill="#143b66"/>'
            f'<rect x="{x-2.3:.1f}" y="152" width="4.6" height="10" fill="#9cc5e0"/>')
    # 5 time labels (UTC)
    labels = []
    for i in range(5):
        x = 70 + i / 4 * 895
        tt = time.strftime("%H:%M", time.gmtime(xs0 + i / 4 * span))
        labels.append(f'<text x="{x:.0f}" y="167" text-anchor="middle">{tt}</text>')
    stats = (f'interval ≈ {period.get("interval","?")}s · jitter MAD {period.get("mad","?")}s · '
             f'{period.get("count","?")} check-ins · size ~{period.get("size","?")}B '
             f'({period.get("cv","?")}% CV)')
    return (
        '<svg viewBox="0 0 1000 200" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Segoe UI,Arial">'
        '<line x1="60" y1="150" x2="975" y2="150" stroke="#9db0c0" stroke-width="1.5"/>'
        f'<g font-size="8.5" fill="#5a6b7b">{"".join(labels)}</g>'
        f'{"".join(ticks)}'
        '<rect x="600" y="16" width="375" height="42" rx="7" fill="#f0f7fc" stroke="#cfe0ee"/>'
        '<text x="614" y="34" font-size="8.6" font-weight="700" fill="#1f6fb2">PERIODICITY ANALYSIS</text>'
        f'<text x="614" y="50" font-size="8.1" fill="#33475b">{_esc(stats)}</text>'
        '</svg>')


def _table(headers, rows) -> str:
    th = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    trs = ""
    for row in rows:
        tds = "".join(f"<td>{c}</td>" for c in row)  # cells may contain spans; not escaped here
        trs += f"<tr>{tds}</tr>"
    return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"


def render_html(f: Finding) -> str:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    parts: List[str] = []
    parts.append(f'<div class="brandbar"><div><div class="big">VIGIL<span>-X</span></div>'
                 f'<div class="tag">Autonomous Threat-Hunting Platform</div></div>'
                 f'<div class="meta"><b>Finding Report</b><br/><b>ID</b> {_esc(f.id)}<br/>'
                 f'<b>Generated</b> {now}<br/><b>Version</b> 0.1 · automated</div></div>')
    parts.append('<div class="classbar"><span><span class="dot">●</span> Confidential — Internal Use Only'
                 '</span><span>Auto-redacted · Timestamps in UTC</span></div>')
    parts.append(f"<h1>{_esc(f.title)}</h1>")
    # KPI strip
    kcells = ""
    for i, (l, v) in enumerate(f.kpis):
        cls = "red" if l == "Severity" and v.lower().startswith(("high", "crit")) else ("blue" if l == "Primary ATT&CK" else "")
        kcells += f'<div class="kpi"><div class="l">{_esc(l)}</div><div class="v {cls}">{_esc(v)}</div></div>'
    parts.append(f'<div class="kpis">{kcells}</div>')
    # key facts
    kv = [("Hypothesis", f.hypothesis), ("Primary technique", f.primary_attack),
          ("Observed window (UTC)", f.observed_window),
          ("Affected asset", f.affected_asset + ((" · user " + f.affected_user) if f.affected_user else "")),
          ("Data sources", f.data_sources)]
    kv_rows = "".join(f'<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>' for k, v in kv if v)
    parts.append(f'<table class="kv"><tbody>{kv_rows}</tbody></table>')

    n = 0
    def sec(title):
        nonlocal n
        n += 1
        return f"<h2>{n} · {_esc(title)}</h2>"

    parts.append(sec("Executive Summary"))
    parts.append(f"<p>{_esc(f.summary)}</p>")

    if f.beacon_times:
        parts.append(sec("Beaconing Activity Over Time"))
        parts.append('<div class="fig"><div class="figtitle">C2 check-ins on a time axis</div>'
                     + _beacon_svg(f.beacon_times, f.periodicity)
                     + '<div class="figcap">Figure — beacon periodicity (data-driven). Regular intervals '
                       'with low jitter and near-constant size indicate automated C2.</div></div>')

    if f.timeline:
        parts.append(sec("Event Timeline (UTC)"))
        rows = [[f'<span class="mono">{_esc(e.time)}</span>', _esc(e.delta), _esc(e.phase), _esc(e.event)]
                for e in f.timeline]
        parts.append(_table(["Time (UTC)", "+Δ", "Phase", "Event"], rows))

    if f.techniques:
        parts.append(sec("MITRE ATT&CK Mapping"))
        observed = {t.tactic for t in f.techniques}
        # map technique tactics onto the fixed strip
        heat = ""
        tactic_ids = {}
        for t in f.techniques:
            tactic_ids.setdefault(t.tactic, []).append(t.id)
        for tac in ALL_TACTICS:
            on = any(tac in obs or obs in tac for obs in observed) or tac in tactic_ids or _tac_alias(tac, observed)
            tid = "·".join(tactic_ids.get(_full_tactic(tac), [])) or "—"
            heat += f'<div class="cell {"on" if on else ""}">{_esc(tac)}<span class="tid">{_esc(tid)}</span></div>'
        parts.append(f'<div class="heat">{heat}</div>')
        rows = [[_esc(t.tactic), _esc(t.technique), f'<span class="mono">{_esc(t.id)}</span>', _esc(t.evidence)]
                for t in f.techniques]
        parts.append(_table(["Tactic", "Technique", "ID", "Evidence in this finding"], rows))

    if f.command_lines:
        parts.append(sec("Suspicious / Malicious Command Lines (Masked)"))
        parts.append('<div class="redact">Command lines are <strong>defanged</strong> and sensitive '
                     'paths are <strong>partially masked</strong>. Full strings are in the evidence store.</div>')
        rows = [[f'<span class="mono">{_esc(c.time)}</span>', f'<span class="mono">{_esc(c.process)}</span>',
                 f'<span class="mono">{_esc(c.cmdline_masked)}</span>', _esc(c.why_flagged),
                 f'<span class="mono">{_esc(c.attack)}</span>'] for c in f.command_lines]
        parts.append(_table(["Time (UTC)", "Process", "Command line (masked)", "Why flagged", "ATT&CK"], rows))

    if f.decoded:
        parts.append(sec("Payload Decoding (Deobfuscation)"))
        parts.append('<p class="figcap" style="text-align:left">Decoded on stored evidence in a safe, '
                     'non-executing context. Revealed URLs/hosts are defanged.</p>')
        for d in f.decoded:
            parts.append(
                '<div class="decode">'
                f'<div class="decbox enc"><div class="hd">Encoded input</div><pre>{_esc(d.encoded)}</pre></div>'
                f'<div class="decbox dec"><div class="hd">Decoded output (defanged)</div><pre>{_esc(d.decoded)}</pre></div>'
                '</div>')
            steps = " · ".join(f"{i+1}) {_esc(s)}" for i, s in enumerate(d.steps))
            yields = f' &nbsp; <b>Yields:</b> {_esc(d.yields)}' if d.yields else ""
            parts.append(f'<div class="steps"><b>Decode steps:</b> {steps}.{yields}</div>')

    if f.iocs:
        parts.append(sec("Indicators of Compromise (Masked / Defanged)"))
        rows = [[_esc(i.type), f'<span class="mono">{_esc(i.indicator_masked)}</span>', _esc(i.context)]
                for i in f.iocs]
        parts.append(_table(["Type", "Indicator (masked)", "Context"], rows))

    if f.recommendations:
        parts.append(sec("Recommended Actions"))
        rows = [[_esc(p), _esc(a)] for p, a in f.recommendations]
        parts.append(_table(["Priority", "Action"], rows))

    if f.sigma:
        parts.append(sec("Drafted Detection (Sigma — for review)"))
        parts.append(f"<pre>{_esc(f.sigma)}</pre>")

    if f.provenance:
        parts.append(sec("Appendix — Provenance"))
        rows = "".join(f'<tr><td>{_esc(k)}</td><td><span class="mono">{_esc(v)}</span></td></tr>'
                       for k, v in f.provenance.items())
        parts.append(f'<table class="kv"><tbody>{rows}</tbody></table>')

    parts.append('<div class="foot"><b>VIGIL-X</b> Finding Report · ' + _esc(f.id) +
                 ' · Confidential — Internal Use Only. All timestamps UTC (ISO-8601). '
                 'Command lines and IOCs are defanged and partially masked; decoded payloads were not executed. '
                 'Full values reside in the authorized evidence store.</div>')

    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{_esc(f.id)}</title>"
            f"<style>{CSS}</style></head><body>" + "".join(parts) + "</body></html>")


def _full_tactic(short: str) -> str:
    return {"Cred Access": "Credential Access", "Lateral": "Lateral Movement",
            "C2": "Command & Control", "Priv Esc": "Privilege Escalation",
            "Exfil": "Exfiltration"}.get(short, short)


def _tac_alias(tac: str, observed: set) -> bool:
    full = _full_tactic(tac)
    return any(full == o or tac == o for o in observed)


def render_finding(f: Finding, out_dir: str, make_pdf: bool = False) -> str:
    os.makedirs(out_dir, exist_ok=True)
    html_path = os.path.join(out_dir, f"{f.id}.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(render_html(f))
    if make_pdf:
        pdf_path = os.path.join(out_dir, f"{f.id}.pdf")
        if _to_pdf(html_path, pdf_path):
            return pdf_path
    return html_path


def _find_edge() -> str:
    for p in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(p):
            return p
    return shutil.which("msedge") or shutil.which("chrome") or shutil.which("chromium") or ""


def _to_pdf(html_path: str, pdf_path: str) -> bool:
    edge = _find_edge()
    if not edge:
        return False
    url = "file:///" + os.path.abspath(html_path).replace("\\", "/")
    try:
        subprocess.run([edge, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--print-to-pdf={pdf_path}", url],
                       timeout=60, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return os.path.exists(pdf_path)
    except Exception:
        return False
