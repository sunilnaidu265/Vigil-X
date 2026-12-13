"""Vigil-X command-line interface.

    python -m vigilx.cli run  --all            [--out out] [--data data] [--pdf] [--internal]
    python -m vigilx.cli run  --hunt beaconing [--out out] ...
    python -m vigilx.cli list
"""
from __future__ import annotations

import argparse
import os
import sys

from .engine import Engine
from .hunts import all_hunts


def cmd_list(_args) -> int:
    print("Available hunts:")
    for h in all_hunts():
        print(f"  {h.id:14s} {h.title}")
        print(f"  {'':14s}   hypothesis: {h.hypothesis}")
        print(f"  {'':14s}   needs: {', '.join(h.required_datasets)}  ·  {h.primary_attack}")
    return 0


def cmd_run(args) -> int:
    if not args.all and not args.hunt:
        print("specify --all or --hunt <id>", file=sys.stderr)
        return 2
    eng = Engine(data_dir=args.data, out_dir=args.out, strict_masking=not args.internal)
    result = eng.run(only=args.hunt, make_pdf=args.pdf)

    print(f"\nVigil-X run complete — {len(result.findings)} finding(s)\n" + "-" * 48)
    for f, path in zip(result.findings, result.reports):
        print(f"  [{f.severity:8s}] {f.status:12s} {f.id}")
        print(f"             {f.title}")
        print(f"             report: {path}")
    print("-" * 48)
    print("Coverage ledger:")
    for tech, asset, outcome in result.coverage:
        print(f"  {tech:12s} {asset:16s} {outcome}")
    print(f"\nQuery budget spent: {result.budget}")
    if result.proposals:
        print("\nProposed actions (await human approval):")
        for p in result.proposals:
            print(f"  - {p['action']} on {p['target']}  ({p['reason']})")
    print(f"\nAudit log: {os.path.join(args.out, 'audit.jsonl')}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vigilx", description="Vigil-X autonomous threat-hunting (MVP)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("run", help="run hunts and generate finding reports")
    pr.add_argument("--all", action="store_true", help="run every hunt")
    pr.add_argument("--hunt", help="run a single hunt by id")
    pr.add_argument("--data", default="data", help="telemetry directory (default: data)")
    pr.add_argument("--out", default="out", help="output directory (default: out)")
    pr.add_argument("--pdf", action="store_true", help="also render PDF (needs Edge/Chrome)")
    pr.add_argument("--internal", action="store_true",
                    help="internal report: show full IPs (default masks them)")
    pr.set_defaults(func=cmd_run)

    pl = sub.add_parser("list", help="list available hunts")
    pl.set_defaults(func=cmd_list)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
