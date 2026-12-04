"""Measure post-quantum TLS readiness of a domain sample and print AGGREGATES only.

Per site: one normal TLS handshake (version + certificate chain) and one HelloRetryRequest
probe each for X25519MLKEM768 and the legacy X25519Kyber768Draft00. No HTTP requests.
Tries https://<domain> first, then www.<domain>.

Raw per-domain results go to --raw (keep them private); aggregates go to --out.

    python measure.py --lb lb_domains.json --tranco top-1m.csv --global-top 1000 --raw raw.jsonl --out results.json
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from kemprobe.certs import inspect_cert
from kemprobe.tls import scan_tls

PROBE_GROUPS = [0x11EC, 0x6399]  # X25519MLKEM768, X25519Kyber768Draft00
MIN_REPORTED = 10                # don't report categories smaller than this (avoids singling out orgs)


def cloudflare_nets():
    """Cloudflare's published edge ranges (official API)."""
    req = urllib.request.Request("https://api.cloudflare.com/client/v4/ips", headers={"User-Agent": "kemprobe-study"})
    data = json.load(urllib.request.urlopen(req, timeout=20))["result"]
    return [ipaddress.ip_network(x) for x in data["ipv4_cidrs"] + data["ipv6_cidrs"]]


def measure(domain: str, timeout: float, cf) -> dict:
    for host in (domain, f"www.{domain}"):
        r = scan_tls(host, 443, timeout, groups=PROBE_GROUPS)
        if r.reachable:
            break
    rec = {"domain": domain, "host": host, "reachable": r.reachable}
    if not r.reachable:
        return rec
    leaf = inspect_cert(r.cert_der) if r.cert_der else None
    try:
        ip = ipaddress.ip_address(socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)[0][4][0])
        on_cf = any(ip in n for n in cf)
    except OSError:
        on_cf = None
    rec.update(tls13=r.tls_version == "TLSv1.3", tls_version=r.tls_version,
               mlkem="X25519MLKEM768" in r.groups, kyber_draft="X25519Kyber768Draft00" in r.groups,
               cert_key=(leaf.key_type.split("-")[0] if leaf else None), cert_bits=(leaf.key_bits if leaf else None),
               cloudflare=on_cf)
    return rec


def pct(n, d):
    return round(100 * n / d, 1) if d else None


def aggregate(recs: list[dict]) -> dict:
    up = [r for r in recs if r["reachable"]]
    n = len(up)
    pq = [r for r in up if r["mlkem"]]
    return {
        "domains": len(recs), "reachable": n,
        "tls13_pct": pct(sum(r["tls13"] for r in up), n),
        "mlkem_pct": pct(len(pq), n), "mlkem_count": len(pq),
        "kyber_draft_only_pct": pct(sum(r["kyber_draft"] and not r["mlkem"] for r in up), n),
        "cert_keys": dict(Counter(r["cert_key"] or "none" for r in up).most_common()),
        "weak_rsa_lt_2048": sum(1 for r in up if r["cert_key"] == "RSA" and (r["cert_bits"] or 0) < 2048),
        "behind_cloudflare_pct": pct(sum(bool(r["cloudflare"]) for r in up), n),
        "mlkem_sites_behind_cloudflare_pct": pct(sum(bool(r["cloudflare"]) for r in pq), len(pq)),
        "mlkem_pct_excluding_cloudflare": pct(sum(r["mlkem"] for r in up if not r["cloudflare"]),
                                               sum(1 for r in up if not r["cloudflare"])),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lb", required=True)
    ap.add_argument("--tranco", required=True)
    ap.add_argument("--global-top", type=int, default=1000)
    ap.add_argument("--raw", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=48)
    ap.add_argument("--timeout", type=float, default=8.0)
    a = ap.parse_args()

    lb = json.load(open(a.lb))
    ranked = [l.strip().split(",", 1)[1] for l in open(a.tranco)]
    popular_lb = {d for d in ranked if d.endswith(".lb")}
    samples = {f"lb:{z}": doms for z, doms in lb.items()}
    samples["global:top"] = ranked[:a.global_top]
    todo = sorted({d for doms in samples.values() for d in doms} | popular_lb)

    cf = cloudflare_nets()
    with ThreadPoolExecutor(a.workers) as pool:
        recs = dict(zip(todo, pool.map(lambda d: measure(d, a.timeout, cf), todo)))
    with open(a.raw, "w") as f:
        for r in recs.values():
            f.write(json.dumps(r) + "\n")

    all_lb = sorted({d for z, doms in lb.items() for d in doms} | popular_lb)
    res = {
        "measured_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "method": "TLS handshake + HRR probes for X25519MLKEM768 / X25519Kyber768Draft00 on port 443 (apex, then www)",
        "samples": {"lebanon_all": aggregate([recs[d] for d in all_lb]),
                    "lebanon_popular_tranco": aggregate([recs[d] for d in sorted(popular_lb)]),
                    "global_top": aggregate([recs[d] for d in samples["global:top"]])},
        "lebanon_by_category": {},
    }
    for z, doms in lb.items():
        agg = aggregate([recs[d] for d in doms])
        if agg["reachable"] >= MIN_REPORTED:
            res["lebanon_by_category"][f"{z}.lb"] = agg
    json.dump(res, open(a.out, "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
