"""kemprobe CLI.

  kemprobe cloudflare.com ssh://github.com --out report
  kemprobe -f targets.txt --plan --workers 32
"""
from __future__ import annotations

import argparse
from pathlib import Path

from . import __version__
from .agent import migration_plan
from .inventory import scan, to_csv, to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kemprobe", description="Post-quantum cryptography readiness scanner")
    ap.add_argument("targets", nargs="*", help="host[:port] for TLS, ssh://host[:port] for SSH")
    ap.add_argument("-f", "--file", help="file with one target per line")
    ap.add_argument("--out", help="write <out>.json, <out>.csv and <out>.md")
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
    print(md)
    if a.out:
        Path(f"{a.out}.json").write_text(to_json(assets))
        Path(f"{a.out}.csv").write_text(to_csv(assets))
        Path(f"{a.out}.md").write_text(md)
    if a.plan:
        plan, mode = migration_plan(assets)
        print(plan)
        if a.out:
            Path(f"{a.out}.plan.md").write_text(plan)
        print(f"[plan mode: {mode}]")
    return 1 if any(x.risk in ("critical",) for x in assets) else 0


if __name__ == "__main__":
    raise SystemExit(main())
