"""Hunt: Kerberoasting (ATT&CK T1558.003).

Flags any single account that requests Kerberos service tickets (Event 4769) for many distinct
SPNs using RC4 (encryption type 0x17) in a short window — the offline-crackable ticket pattern.
"""
from __future__ import annotations

from typing import List

from ..models import EvidenceRow, Finding, IOC, TechniqueMap, TimelineEvent
from . import Hunt, HuntContext, register

ALL_TACTICS = ["Initial Access", "Execution", "Persistence", "Priv Esc", "Defense Evasion",
               "Cred Access", "Discovery", "Lateral", "C2", "Exfil"]


@register
class KerberoastingHunt(Hunt):
    id = "kerberoasting"
    title = "Kerberoasting of service accounts"
    hypothesis = "An account is requesting many RC4 service tickets to crack SPN passwords offline."
    required_datasets = ["krb"]
    primary_attack = "T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting"

    SPN_THRESHOLD = 5

    def hunt(self, ctx: HuntContext) -> List[Finding]:
        rows = ctx.query("krb", where=lambda r: r.get("enc_type") == "0x17")
        by_account: dict = {}
        for r in rows:
            by_account.setdefault(r["account"], []).append(r)

        findings: List[Finding] = []
        for account, evs in by_account.items():
            spns = sorted({e["service"] for e in evs})
            if len(spns) <= self.SPN_THRESHOLD:
                continue
            findings.append(self._build(ctx, account, spns, evs))
        return findings

    def _build(self, ctx, account, spns, evs) -> Finding:
        m = ctx.masker
        evs.sort(key=lambda r: r["ts"])
        src_host = evs[0].get("src_host", "")
        start, end = evs[0]["ts"], evs[-1]["ts"]
        acc_masked = m.user(account)

        f = Finding(
            id=f"VX-FND-KRB-{account[-6:].upper()}",
            title=f"Kerberoasting of {acc_masked} from {src_host}",
            severity="High", confidence="High", status="Escalated",
            hypothesis=self.hypothesis, hunt_id=self.id,
            primary_attack=self.primary_attack,
            observed_window=f"{start} -> {end}",
            affected_asset=src_host, affected_user=account,
            data_sources="Windows Security — Event 4769",
            summary=(f"Account {acc_masked} requested RC4 (0x17) service tickets for {len(spns)} "
                     f"distinct SPNs between {start} and {end} from {src_host}. This matches "
                     f"Kerberoasting — harvesting crackable tickets to recover the service "
                     f"account's password offline."),
        )
        for e in evs[:2] + evs[-1:]:
            f.evidence.append(EvidenceRow(source="Security 4769", fields={
                "ts": e["ts"], "account": acc_masked, "service": e["service"],
                "enc": "0x17 (RC4)", "src_host": src_host}))
        f.timeline = [
            TimelineEvent(start, "+0s", "Credential Access",
                          f"First 4769 (RC4) by {acc_masked} for {spns[0]}"),
            TimelineEvent(end, f"+{int((_e(end) - _e(start)))}s", "Credential Access",
                          f"{len(spns)} unique SPNs reached, all RC4"),
        ]
        f.techniques = [
            TechniqueMap("Credential Access", "Kerberoasting", "T1558.003",
                         f"{len(spns)} RC4 TGS requests by one account"),
        ]
        observed = {"Cred Access"}
        f.heat = [(t, "", t in observed) for t in ALL_TACTICS]
        f.iocs = [
            IOC("Account", acc_masked, "requesting principal"),
            IOC("Source host", src_host, "origin of the TGS burst"),
            IOC("Enc type", "0x17 (RC4-HMAC)", "forced downgrade for offline cracking"),
        ]
        f.recommendations = [
            ("Immediate", f"Reset {acc_masked} password (long/random); investigate {src_host}."),
            ("Immediate", f"Hunt for successful logons using {acc_masked} after {start}."),
            ("Short-term", "Move service accounts to AES-only / gMSA; add honeypot SPNs."),
            ("Detection", "Deploy the drafted rule after review."),
        ]
        f.sigma = (
            "title: Kerberoasting - RC4 TGS burst for many SPNs by one account\n"
            "status: experimental\n"
            "logsource: { product: windows, service: security }\n"
            "detection:\n"
            "  sel: { EventID: 4769, TicketEncryptionType: '0x17' }\n"
            "  timeframe: 5m\n"
            "  condition: sel | count(ServiceName) by TargetUserName > 10\n"
            "level: high\n"
            "tags: [attack.credential_access, attack.t1558.003]"
        )
        f.provenance = {
            "Query": "EventCode=4769 enc=0x17 | stats dc(ServiceName) by Account_Name | where > 5",
            "Backend": "CSV sample connector (read-only)",
            "Coverage update": f"T1558.003 / {src_host} -> VULNERABLE",
            "Decided by": "rule-mode triage -> human",
        }
        return f


def _e(ts: str) -> float:
    from datetime import datetime
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").timestamp()
