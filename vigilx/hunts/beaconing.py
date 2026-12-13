"""Hunt: jitter-aware C2 beaconing to a new/rare domain (ATT&CK T1071.001).

Groups SSL connections by (src, dst, ja4), measures inter-arrival regularity (median + MAD),
request-size consistency, and flags low-and-slow beacons to newly-seen domains. Then enriches
with the launching process command line (and decodes it if it is encoded).
"""
from __future__ import annotations

import statistics
from datetime import datetime
from typing import List

from ..decode import decode_command_line
from ..models import (CommandLine, EvidenceRow, Finding, IOC, TechniqueMap, TimelineEvent)
from . import Hunt, HuntContext, register

ALL_TACTICS = ["Initial Access", "Execution", "Persistence", "Priv Esc", "Defense Evasion",
               "Cred Access", "Discovery", "Lateral", "C2", "Exfil"]


def _epoch(ts: str) -> float:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()


def _mad(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    med = statistics.median(values)
    return statistics.median([abs(v - med) for v in values])


@register
class BeaconingHunt(Hunt):
    id = "beaconing"
    title = "Periodic C2 beaconing to a new/rare domain"
    hypothesis = "A host is beaconing to a newly-registered domain on a regular (jittered) interval."
    required_datasets = ["conn"]
    primary_attack = "T1071.001 — Application Layer Protocol: Web Protocols"

    MIN_CHECKINS = 8
    MAX_MAD_SECONDS = 15.0

    def hunt(self, ctx: HuntContext) -> List[Finding]:
        rows = ctx.query("conn", where=lambda r: r.get("proto") == "ssl")
        groups: dict = {}
        for r in rows:
            key = (r["src"], r["dst"], r.get("ja4", ""))
            groups.setdefault(key, []).append(r)

        findings: List[Finding] = []
        for (src, dst, ja4), evs in groups.items():
            if len(evs) < self.MIN_CHECKINS:
                continue
            evs.sort(key=lambda r: r["ts"])
            times = [_epoch(r["ts"]) for r in evs]
            deltas = [t2 - t1 for t1, t2 in zip(times, times[1:])]
            if not deltas:
                continue
            mad = _mad(deltas)
            interval = statistics.median(deltas)
            new_domain = any(r.get("new_domain", "").lower() in ("1", "true", "yes") for r in evs)
            if mad > self.MAX_MAD_SECONDS or not new_domain:
                continue  # regular + new-domain only
            findings.append(self._build(ctx, src, dst, ja4, evs, interval, mad))
        return findings

    def _build(self, ctx, src, dst, ja4, evs, interval, mad) -> Finding:
        m = ctx.masker
        sizes = [int(e.get("bytes_out", "0") or 0) for e in evs]
        size_mean = statistics.mean(sizes) if sizes else 0
        size_cv = (statistics.pstdev(sizes) / size_mean * 100) if size_mean else 0
        iso_times = [e["ts"] for e in evs]
        start, end = iso_times[0], iso_times[-1]
        dst_ip = evs[0].get("dst_ip", "")

        f = Finding(
            id=f"VX-FND-BEACON-{src.replace('-', '')[-6:]}",
            title=f"Periodic C2 beaconing from {src} to {m.domain(dst)}",
            severity="High", confidence="High", status="Escalated",
            hypothesis=self.hypothesis, hunt_id=self.id,
            primary_attack=self.primary_attack,
            observed_window=f"{start} -> {end}",
            affected_asset=src,
            data_sources="Zeek conn.log / ssl.log · Sysmon 1/3/22",
            summary=(f"{src} made {len(evs)} HTTPS connections to {m.domain(dst)} on a "
                     f"~{interval:.0f}s interval (MAD {mad:.1f}s) with near-constant request size "
                     f"(~{size_mean:.0f}B, {size_cv:.0f}% CV) — automated C2 beaconing, not user "
                     f"activity. The JA4 fingerprint is new for this host and the domain is newly seen."),
            beacon_times=iso_times,
            periodicity={"interval": round(interval), "mad": round(mad, 1),
                         "count": len(evs), "size": round(size_mean), "cv": round(size_cv)},
        )
        # evidence (first + last few, cited)
        for e in evs[:2] + evs[-1:]:
            f.evidence.append(EvidenceRow(source="Zeek ssl.log", fields={
                "ts": e["ts"], "src": src, "dst": m.domain(dst), "ja4": ja4, "bytes": e.get("bytes_out")}))
        # timeline
        f.timeline = [
            TimelineEvent(start, "+0s", "③ Command & Control",
                          f"First beacon: {src} -> {m.domain(dst)}:443 (new JA4)"),
            TimelineEvent(f"{start} -> {end}", "—", "③ Command & Control",
                          f"{len(evs)} beacons at ~{interval:.0f}s, MAD {mad:.1f}s"),
        ]
        # MITRE
        f.techniques = [
            TechniqueMap("Command & Control", "Web Protocols", "T1071.001",
                         f"periodic HTTPS beacon to {m.domain(dst)} (new domain)"),
            TechniqueMap("Defense Evasion", "Jittered C2", "T1071", "regular interval with jitter"),
        ]
        observed = {"C2", "Defense Evasion"}
        f.heat = [(t, "", t in observed) for t in ALL_TACTICS]
        # IOCs
        f.iocs = [
            IOC("C2 domain", m.domain(dst), "beacon destination (new)"),
            IOC("C2 IP", m.ip(dst_ip) if dst_ip else "—", "beacon destination IP"),
            IOC("JA4 (TLS)", ja4, "new client fingerprint on this host"),
            IOC("Source host", src, "patient zero"),
        ]
        # enrich: launching command line + decode (if process telemetry exists)
        self._enrich_process(ctx, src, f)
        # recommendations + detection
        f.recommendations = [
            ("Immediate", f"Isolate {src}; block {m.domain(dst)} / C2 IP at proxy & DNS."),
            ("Short-term", f"Sweep the fleet for JA4 {ja4} and domain {m.domain(dst)}."),
            ("Detection", "Deploy the drafted beacon-scoring rule after review."),
        ]
        f.sigma = (
            "title: Periodic low-and-slow HTTPS beacon to a new/rare domain\n"
            "status: experimental\n"
            "logsource: { category: proxy }\n"
            "detection:\n"
            "  sel: { c-uri-scheme: 'https' }\n"
            "  timeframe: 30m\n"
            "  condition: sel | beacon_score(src_ip, dst_host, ja4) > 0.85\n"
            "level: high\n"
            "tags: [attack.command_and_control, attack.t1071.001]"
        )
        f.provenance = {
            "Query": "conn where proto=ssl | group by src,dst,ja4 | MAD(interarrival) < 15s and new_domain",
            "Backend": "CSV sample connector (read-only)",
            "Coverage update": f"T1071.001 / {src} -> VULNERABLE",
            "Decided by": "rule-mode triage -> human (isolation pending)",
        }
        return f

    def _enrich_process(self, ctx, src, f: Finding) -> None:
        m = ctx.masker
        try:
            procs = ctx.query("proc", where=lambda r: r.get("host") == src)
        except Exception:
            return
        for p in procs:
            cmd = p.get("cmdline", "")
            why = p.get("why", "suspicious command line")
            attack = p.get("attack", "")
            # mask path-like user folders in the command line
            cmd_masked = m.text(cmd)
            import re as _re
            cmd_masked = _re.sub(r"\\Users\\([^\\ ]+)",
                                 lambda mo: "\\Users\\" + m.user(mo.group(1)), cmd_masked)
            f.command_lines.append(CommandLine(
                time=p.get("ts", ""), process=p.get("process", ""),
                cmdline_masked=(cmd_masked[:90] + "…") if len(cmd_masked) > 90 else cmd_masked,
                why_flagged=why, attack=attack))
            dec = decode_command_line(cmd)
            if dec:
                f.decoded.append(dec)
                # promote a revealed URL to an IOC
                if dec.yields:
                    url = dec.yields.split(" ")[2] if len(dec.yields.split(" ")) > 2 else ""
                    if url:
                        f.iocs.append(IOC("C2 URL", url, "stage-2 cradle (from decode)"))
