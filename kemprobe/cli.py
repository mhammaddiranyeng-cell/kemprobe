"""kemprobe CLI.

  kemprobe cloudflare.com ssh://github.com --out report
  kemprobe -f targets.txt --plan --workers 32
"""
from __future__ import annotations

import argparse
from pathlib import Path

from . import __version__
from .agent import migration_plan
from .cbom import to_cbom_json
from .inventory import RISK_ORDER, scan, to_csv, to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kemprobe", description="Post-quantum cryptography readiness scanner")
    ap.add_argument("targets", nargs="*", help="host[:port] (TLS) or scheme://host[:port]: ssh, smtp, submission, smtps, mqtts, modbus-tls, opc.tcp")
    ap.add_argument("-f", "--file", help="file with one target per line")
    ap.add_argument("--out", help="write <out>.json, <out>.csv, <out>.md and <out>.cdx.json (CycloneDX CBOM)")
    ap.add_argument("--cbom", help="write a CycloneDX 1.6 CBOM to this path")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="critical",
                    help="exit 1 if any endpoint is at or above this risk (default: critical)")
    ap.add_argument("-q", "--quiet", action="store_true", help="do not print the report")
    ap.add_argument("--plan", action="store_true", help="also write a migration plan (Claude if ANTHROPIC_API_KEY is set)")
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--workers", type=int, default=16, help="targets scanned in parallel (default 16)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    targets = list(a.targets)
    if a.file:
        targets += [l.strip() for l in Path(a.file).read_text().splitlines() if l.strip() and not l.startswith("#")]
    if not targets:
        ap.error("no targets")
    assets = scan(targets, a.timeout, a.workers)
    md = to_markdown(assets)
    if not a.quiet:
        print(md)
    cbom = to_cbom_json(assets) if (a.cbom or a.out) else None
    if a.cbom:
        Path(a.cbom).write_text(cbom)
    if a.out:
        Path(f"{a.out}.cdx.json").write_text(cbom)
        Path(f"{a.out}.json").write_text(to_json(assets))
        Path(f"{a.out}.csv").write_text(to_csv(assets))
        Path(f"{a.out}.md").write_text(md)
    if a.plan:
        plan, mode = migration_plan(assets)
        if not a.quiet:
            print(plan)
        if a.out:
            Path(f"{a.out}.plan.md").write_text(plan)
        print(f"[plan mode: {mode}]")
    if a.fail_on == "never":
        return 0
    worst = min((RISK_ORDER[x.risk] for x in assets), default=RISK_ORDER["ok"])
    return 1 if worst <= RISK_ORDER[a.fail_on] else 0


if __name__ == "__main__":
    raise SystemExit(main())
