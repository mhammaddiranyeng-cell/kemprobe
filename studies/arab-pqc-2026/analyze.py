"""Aggregate a private wave file into publishable totals (no per-domain data leaves this script).

    python analyze.py raw_w1.jsonl --out results_w1.json --md results_w1.md
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter, defaultdict

MIN_CELL = 10   # suppress any group with fewer reachable endpoints than this
Z = 1.96

PROVIDERS = {
    "Cloudflare": {13335, 209242},
    "Akamai": {20940, 16625, 16702, 32787, 33905, 35994, 63949},
    "Fastly": {54113},
    "Amazon": {16509, 14618, 8987},
    "Google": {15169, 396982, 19527, 36040, 43515},
    "Microsoft": {8075, 8068, 8069, 12076},
}
BIG = set(PROVIDERS)
COUNTRIES = {"lb": "Lebanon", "jo": "Jordan", "ae": "UAE", "sa": "Saudi Arabia", "qa": "Qatar", "eg": "Egypt"}


def provider(rec: dict) -> str:
    asn = rec.get("asn")
    for name, asns in PROVIDERS.items():
        if asn in asns:
            return name
    return "Other" if asn else "Unknown"


def wilson(k: int, n: int) -> tuple[float, float, float] | None:
    if n == 0:
        return None
    p = k / n
    d = 1 + Z * Z / n
    c = (p + Z * Z / (2 * n)) / d
    h = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / d
    return round(100 * p, 1), round(100 * max(0, c - h), 1), round(100 * min(1, c + h), 1)


def share(k, n):
    w = wilson(k, n)
    return None if w is None or n < MIN_CELL else {"pct": w[0], "ci95": [w[1], w[2]], "k": k, "n": n}


def web_summary(recs: list[dict]) -> dict:
    up = [r["web"] for r in recs if r["web"].get("reachable")]
    n = len(up)
    if n < MIN_CELL:
        return {"domains": len(recs), "reachable": n, "suppressed": True}
    prov = Counter(provider(w) for w in up)
    big = [w for w in up if provider(w) in BIG]
    rest = [w for w in up if provider(w) not in BIG]
    cf = [w for w in up if provider(w) == "Cloudflare"]
    pq = [w for w in up if w.get("pq")]
    return {
        "domains": len(recs), "reachable": n,
        "pq": share(len(pq), n),
        "tls13": share(sum(w.get("tls_version") == "TLSv1.3" for w in up), n),
        "pq_on_big_providers": share(sum(w.get("pq") for w in big), len(big)),
        "pq_elsewhere": share(sum(w.get("pq") for w in rest), len(rest)),
        "pq_on_cloudflare": share(sum(w.get("pq") for w in cf), len(cf)),
        "share_on_big_providers": share(len(big), n),
        "pq_sites_on_big_providers": share(sum(provider(w) in BIG for w in pq), len(pq)),
        "providers": {k: round(100 * v / n, 1) for k, v in prov.most_common()},
        "cert_keys": {k: round(100 * v / n, 1) for k, v in Counter(w.get("cert_key") or "none" for w in up).most_common()},
    }


def mail_provider(m: dict) -> str:
    mx = m.get("mx") or ""
    if mx.endswith(("google.com", "googlemail.com")):
        return "Google"
    if mx.endswith(("outlook.com", "protection.outlook.com")):
        return "Microsoft"
    return provider(m) if m.get("asn") else "Other"


def mail_summary(recs: list[dict], probed: bool) -> dict:
    with_mx = [r["mail"] for r in recs if r["mail"].get("mx_status") == "ok"]
    n = len(with_mx)
    out = {"domains": len(recs), "with_mx": share(n, len(recs))}
    if n >= MIN_CELL:
        out["mx_providers"] = {k: round(100 * v / n, 1) for k, v in Counter(mail_provider(m) for m in with_mx).most_common(6)}
    if probed:
        acc = [m for m in with_mx if m.get("reachable")]
        rej = [m for m in with_mx if not m.get("reachable") and "greeting 5" in (m.get("error") or "")]
        out["smtp_rejected_at_greeting"] = share(len(rej), n)
        out["starttls"] = share(sum(bool(m.get("starttls")) for m in acc), len(acc))
        tls = [m for m in acc if m.get("starttls")]
        out["pq"] = share(sum(bool(m.get("pq")) for m in tls), len(tls))
    return out


def stratified(groups: dict, frame_n: dict) -> dict | None:
    """Country estimate: census strata (gov, edu) + sampled 'other', weighted by frame size."""
    num = den = var = 0.0
    for s in ("gov", "edu", "other"):
        recs = groups.get(s, [])
        up = [r["web"] for r in recs if r["web"].get("reachable")]
        N = frame_n.get(s, 0)
        if not up or not N:
            continue
        p = sum(bool(w.get("pq")) for w in up) / len(up)
        Nh = N * len(up) / len(recs)          # reachable population, estimated
        num += Nh * p
        den += Nh
        # No finite-population correction: even census strata are an imperfect, one-day snapshot
        # (non-response, vantage effects), so we keep binomial sampling error, as Wilson does per group.
        var += Nh * Nh * p * (1 - p) / len(up)
    if not den:
        return None
    p, se = num / den, math.sqrt(var) / den
    return {"pct": round(100 * p, 1), "ci95": [round(100 * max(0, p - Z * se), 1), round(100 * min(1, p + Z * se), 1)]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("--out", required=True)
    ap.add_argument("--md", required=True)
    a = ap.parse_args()
    lines = open(a.raw).read().splitlines()
    meta = json.loads(lines[0])["meta"]
    recs = [json.loads(l) for l in lines[1:]]
    by_tag = defaultdict(list)
    for r in recs:
        for t in r["tags"]:
            by_tag[t].append(r)

    # defence in depth: never publish domain lists, whatever the raw meta contains
    for fm in meta.get("frame_methods", {}).values():
        fm.pop("domains", None)
        fm.pop("per_zone_domains", None)
    res = {"meta": meta, "groups": {}, "countries": {}}
    for tag in sorted(by_tag):
        res["groups"][tag] = {"web": web_summary(by_tag[tag]), "mail": mail_summary(by_tag[tag], meta.get("smtp_probe"))}
    for tld, name in COUNTRIES.items():
        frame = meta["frame_methods"].get(tld, {})
        zones = frame.get("zones", {})
        frame_n = Counter()
        for z, info in zones.items():
            sld = z.split(".")[0]
            frame_n[{"gov": "gov", "edu": "edu", "ac": "edu"}.get(sld, "other")] += info.get("n", 0)
        groups = {s: by_tag.get(f"{tld}:{s}", []) for s in ("gov", "edu", "other")}
        res["countries"][tld] = {"name": name, "frame_n": dict(frame_n), "web_pq_estimate": stratified(groups, frame_n)}
    json.dump(res, open(a.out, "w"), indent=2)

    def cell(x):
        return "–" if not x else f"{x['pct']}% [{x['ci95'][0]}–{x['ci95'][1]}] (n={x['n']})"

    md = [f"# Wave {meta['wave']} results ({meta['measured_at'][:10]})", "",
          "| Group | Reachable | Web ML-KEM | ...on big providers | ...elsewhere | Sites on big providers | TLS 1.3 |",
          "|---|---|---|---|---|---|---|"]
    for tag, g in res["groups"].items():
        w = g["web"]
        if w.get("suppressed"):
            md.append(f"| {tag} | {w['reachable']} | suppressed (n<{MIN_CELL}) | | | | |")
            continue
        md.append(f"| {tag} | {w['reachable']}/{w['domains']} | {cell(w['pq'])} | {cell(w['pq_on_big_providers'])} | "
                  f"{cell(w['pq_elsewhere'])} | {cell(w['share_on_big_providers'])} | {cell(w['tls13'])} |")
    md += ["", "| Country | Frame (gov/edu/other) | Weighted web ML-KEM estimate |", "|---|---|---|"]
    for tld, c in res["countries"].items():
        e = c["web_pq_estimate"]
        fn = c["frame_n"]
        md.append(f"| {c['name']} | {fn.get('gov', 0)}/{fn.get('edu', 0)}/{fn.get('other', 0)} | "
                  f"{(str(e['pct']) + '% [' + str(e['ci95'][0]) + '–' + str(e['ci95'][1]) + ']') if e else '–'} |")
    md += ["", "| Group | Domains with MX | Mail provider mix |", "|---|---|---|"]
    for tag, g in res["groups"].items():
        m = g["mail"]
        md.append(f"| {tag} | {cell(m.get('with_mx'))} | " + ", ".join(f"{k} {v}%" for k, v in m.get("mx_providers", {}).items()) + " |")
    open(a.md, "w").write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
