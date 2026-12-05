"""Aggregate a private wave file into publishable totals. No per-domain data leaves this script.

Every figure quoted in PAPER.md is computed here (see the "pooled" section of the output), so the
paper can be regenerated from the private raw file alone:

    python analyze.py raw_w1_v2.jsonl --out results_w1.json --md results_w1.md

Network categories (web and mail), decided per IP from its origin AS:
  CDN        Cloudflare, Akamai, Fastly, Imperva, other CDNs
  Cloud      Amazon, Google, Microsoft, Oracle, Alibaba
  Government network   AS name matches GOV_PATTERNS (national IT centres, digital-government authorities)
  National telecom     AS name matches TELCO_PATTERNS (incumbent operators and their hosting arms)
  Commercial hosting   anything else with a known AS
Mail adds two categories decided from the MX host name first: mail-security gateways (Proofpoint,
Trend Micro, ...) and hosted mail (Google, Microsoft, Zoho, ...).
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
from collections import Counter, defaultdict

MIN_CELL = 10   # suppress any cell with fewer reachable endpoints than this
Z = 1.96
ARAB = {"lb": "Lebanon", "jo": "Jordan", "ae": "UAE", "sa": "Saudi Arabia", "qa": "Qatar", "eg": "Egypt"}
COUNTRIES = ARAB

CDN = {
    "Cloudflare": {13335, 209242},
    "Akamai": {20940, 16625, 16702, 32787, 33905, 35994, 12222},   # CDN edge only
    "Fastly": {54113},
    "Imperva": {19551, 62571},
    "Other CDN": {30148, 15133, 33438, 12989, 199524, 200325, 60068, 136165},
}
CLOUD = {
    "Amazon": {16509, 14618, 8987},
    "Google": {15169, 396982, 19527, 36040, 43515},
    "Microsoft": {8075, 8068, 8069, 12076},
    "Oracle": {31898, 7160},
    "Alibaba": {45102, 37963, 24429},
    "Linode (Akamai Cloud)": {63949},   # rented servers; customers run their own TLS
}
GOV_PATTERNS = [r"NATIONAL INFORMATION", r"DIGITAL AUTHORITY", r"DIGITAL GOVERN", r"DIGITAL DUBAI", r"SMART DUBAI",
                r"MINISTRY", r"GOVERNMENT", r"\bSDAIA\b", r"\bIDSC\b", r"\bNITC\b", r"E-?GOV", r"CABINET",
                r"\bMCIT\b", r"\bTDRA\b"]
TELCO_PATTERNS = [r"TELECOM", r"\bOGERO", r"OOREDOO", r"ETISALAT", r"EMIRATES[- ]INTERNET", r"EMIRATES INTEGRATED",
                  r"\bDU-AS", r"MOBILY", r"ETIHAD ETISALAT", r"\bSTC\b", r"SAUDI TELECOM", r"\bZAIN\b", r"ORANGE",
                  r"LINK EGYPT", r"LINK\.NET", r"\bTE-AS\b", r"AWALNET", r"ARABIAN INTERNET", r"VODAFONE", r"BATELCO",
                  r"OMANTEL", r"UMNIAH", r"JORDAN DATA", r"TERRANET", r"\bIDM\b", r"SODETEL", r"\bQTEL\b", r"\bWE\b"]
MAIL_SECURITY = {
    "Proofpoint": ("pphosted.com", "ppe-hosted.com", "proofpoint.com"),
    "Mimecast": ("mimecast.com", "mimecast.co.za"),
    "Cisco Secure Email": ("iphmx.com",),
    "Barracuda": ("barracudanetworks.com",),
    "Trend Micro": ("trendmicro.com", "trendmicro.eu"),
    "Broadcom (Symantec)": ("messagelabs.com",),
    "Sophos": ("sophos.com",),
    "Forcepoint": ("mailcontrol.com",),
    "Trellix (FireEye)": ("fireeyecloud.com",),
    "Hornetsecurity": ("hornetsecurity.com",),
    "SpamExperts": ("spamexperts.com", "antispamcloud.com"),
}
MAIL_SECURITY_ASNS = {"Proofpoint": {22843, 26211, 52129}, "Mimecast": {30031, 42427}, "Barracuda": {15324},
                      "Cisco Secure Email": {16417}, "Trend Micro": {16880}}
HOSTED_MAIL = {
    "Google": ("google.com", "googlemail.com"),
    "Microsoft": ("outlook.com",),
    "Zoho": ("zoho.com", "zoho.eu"),
    "Other hosted mail": ("secureserver.net", "hostinger.com", "yandex.net", "emailsrvr.com", "titan.email", "mail.ovh.net"),
}
KINDS = ["CDN", "Cloud", "Government network", "National telecom", "Commercial hosting", "Unknown"]
OUTSIDE = {"Government network", "National telecom", "Commercial hosting"}   # "outside CDNs and clouds"


# ---------------------------------------------------------------- classification
def provider(rec: dict) -> str:
    """Named provider (CDN or cloud) or a network category."""
    asn = rec.get("asn")
    for table in (CDN, CLOUD):
        for name, asns in table.items():
            if asn in asns:
                return name
    if not asn:
        return "Unknown"
    name = (rec.get("as_name") or "").upper()
    if any(re.search(p, name) for p in GOV_PATTERNS):
        return "Government network"
    if any(re.search(p, name) for p in TELCO_PATTERNS):
        return "National telecom"
    return "Commercial hosting"


def kind(cat: str) -> str:
    if cat in CDN:
        return "CDN"
    if cat in CLOUD:
        return "Cloud"
    return cat


def mail_category(m: dict) -> tuple[str, str]:
    """(kind, name) for a mail record: mail-security gateway, hosted mail, or a network kind."""
    mx = (m.get("mx") or "").lower()
    for name, sfx in MAIL_SECURITY.items():
        if mx.endswith(sfx):
            return "Mail-security gateway", name
    for name, asns in MAIL_SECURITY_ASNS.items():
        if m.get("asn") in asns:
            return "Mail-security gateway", name
    for name, sfx in HOSTED_MAIL.items():
        if mx.endswith(sfx):
            return "Hosted mail", name
    cat = provider(m)
    return kind(cat), cat


# ---------------------------------------------------------------- statistics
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
    return None if w is None or n < MIN_CELL else {"pct": w[0], "ci95": [w[1], w[2]], "k": int(k), "n": int(n)}


def count(k: int):
    """Counts of organisations below MIN_CELL are not published (0 is kept: it identifies no one)."""
    return int(k) if k == 0 or k >= MIN_CELL else f"<{MIN_CELL}"


def vendor_counts(counter: Counter) -> dict:
    """Name vendors with at least MIN_CELL domains; pool the rest as 'other gateways'."""
    out = {k: v for k, v in counter.most_common() if v >= MIN_CELL}
    rest = sum(v for v in counter.values() if v < MIN_CELL)
    if rest:
        out["other gateways"] = count(rest)
    return out


def pct_dist(counter: Counter, n: int) -> dict:
    return {k: round(100 * v / n, 1) for k, v in counter.most_common()} if n >= MIN_CELL else {}


def stratified(groups: dict, frame_n: dict) -> dict | None:
    """Country estimate: census strata (gov, edu) + sampled 'other', weighted by frame size.
    No finite-population correction: even census strata are an imperfect one-day snapshot."""
    num = den = var = 0.0
    for s in ("gov", "edu", "other"):
        recs = groups.get(s, [])
        up = [r["web"] for r in recs if r["web"].get("reachable")]
        N = frame_n.get(s, 0)
        if not up or not N:
            continue
        p = sum(bool(w.get("pq")) for w in up) / len(up)
        Nh = N * len(up) / len(recs)
        num += Nh * p
        den += Nh
        var += Nh * Nh * p * (1 - p) / len(up)
    if not den:
        return None
    p, se = num / den, math.sqrt(var) / den
    return {"pct": round(100 * p, 1), "ci95": [round(100 * max(0, p - Z * se), 1), round(100 * min(1, p + Z * se), 1)]}


# ---------------------------------------------------------------- summaries
def web_block(webs: list[dict]) -> dict:
    """Everything we report about a set of reachable web endpoints."""
    n = len(webs)
    if n < MIN_CELL:
        return {"reachable": n, "suppressed": True}
    cats = [provider(w) for w in webs]
    kinds = [kind(c) for c in cats]
    pq = [w.get("pq") for w in webs]
    t13 = [w.get("tls_version") == "TLSv1.3" for w in webs]
    out_idx = [i for i, k in enumerate(kinds) if k in OUTSIDE]
    by_kind = {}
    for k in KINDS:
        idx = [i for i, x in enumerate(kinds) if x == k]
        by_kind[k] = {"share": share(len(idx), n), "pq": share(sum(pq[i] for i in idx), len(idx))}
    rates = {}
    for name in list(CDN) + list(CLOUD):
        idx = [i for i, c in enumerate(cats) if c == name]
        rates[name] = share(sum(pq[i] for i in idx), len(idx))
    pq_idx = [i for i in range(n) if pq[i]]
    return {
        "reachable": n,
        "pq": share(sum(pq), n),
        "tls13": share(sum(t13), n),
        "by_kind": by_kind,
        "cdn_or_cloud": share(sum(k in ("CDN", "Cloud") for k in kinds), n),
        "outside_cdn_cloud": {
            "share": share(len(out_idx), n),
            "pq": share(sum(pq[i] for i in out_idx), len(out_idx)),
            "pq_if_tls13": share(sum(pq[i] for i in out_idx if t13[i]), sum(t13[i] for i in out_idx)),
            "no_tls13": share(sum(not t13[i] for i in out_idx), len(out_idx)),
        },
        "pq_rate_by_provider": rates,
        "pq_sites_by_kind": pct_dist(Counter(kinds[i] for i in pq_idx), len(pq_idx)),
        "pq_sites_by_provider": pct_dist(Counter(cats[i] for i in pq_idx), len(pq_idx)),
        "provider_mix": pct_dist(Counter(cats), n),
        "cert_keys": pct_dist(Counter(w.get("cert_key") or "none" for w in webs), n),
        "pq_groups": {g: count(k) for g, k in Counter(g for w in webs if w.get("pq")
                                                       for g in w.get("groups", []) if "MLKEM" in g).items()},
    }


def mail_block(recs: list[dict], probed: bool) -> dict:
    with_mx = [r["mail"] for r in recs if r["mail"].get("mx_status") == "ok"]
    n = len(with_mx)
    cats = [mail_category(m) for m in with_mx]
    out = {"domains": len(recs), "with_mx": share(n, len(recs)),
           "mx_kind": pct_dist(Counter(k for k, _ in cats), n),
           "mx_provider": pct_dist(Counter(name for _, name in cats), n),
           "mail_security_domains": vendor_counts(Counter(name for k, name in cats if k == "Mail-security gateway"))}
    if probed:
        acc = [m for m in with_mx if m.get("reachable")]
        tls = [m for m in acc if m.get("starttls")]
        out["smtp_rejected_at_greeting"] = share(sum("greeting 5" in (m.get("error") or "") for m in with_mx), n)
        out["starttls"] = share(len(tls), len(acc))
        out["pq"] = share(sum(bool(m.get("pq")) for m in tls), len(tls))
    return out


def reachable(recs):
    return [r["web"] for r in recs if r["web"].get("reachable")]


def sanitize_meta(meta: dict) -> dict:
    """Defence in depth: no domain lists and no local file paths in published metadata."""
    meta = json.loads(json.dumps(meta))
    for fm in meta.get("frame_methods", {}).values():
        fm.pop("domains", None)
        fm.pop("per_zone_domains", None)
    for k, v in list(meta.items()):
        if isinstance(v, str) and ("/" in v or "\\" in v):
            meta[k] = os.path.basename(v)
    return meta


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("--out", required=True)
    ap.add_argument("--md", required=True)
    a = ap.parse_args()
    lines = open(a.raw).read().splitlines()
    meta = sanitize_meta(json.loads(lines[0])["meta"])
    recs = [json.loads(l) for l in lines[1:]]
    by_tag = defaultdict(list)
    for r in recs:
        for t in r["tags"]:
            by_tag[t].append(r)
    probed = bool(meta.get("smtp_probe"))

    res = {"meta": meta, "groups": {}, "countries": {}, "pooled": {}}
    for tag in sorted(by_tag):
        res["groups"][tag] = {"domains": len(by_tag[tag]), "web": web_block(reachable(by_tag[tag])),
                              "mail": mail_block(by_tag[tag], probed)}

    # country estimates
    for tld, name in ARAB.items():
        zones = meta["frame_methods"].get(tld, {}).get("zones", {})
        frame_n = Counter()
        for z, info in zones.items():
            frame_n[{"gov": "gov", "edu": "edu", "ac": "edu"}.get(z.split(".")[0], "other")] += info.get("n", 0)
        groups = {s: by_tag.get(f"{tld}:{s}", []) for s in ("gov", "edu", "other")}
        res["countries"][tld] = {"name": name, "frame_n": dict(frame_n), "frame_zones": len(zones),
                                 "web_pq_estimate": stratified(groups, frame_n)}

    # pooled figures quoted in the paper
    is_arab = lambda r: any(t.split(":")[0] in ARAB for t in r["tags"])
    # Government is defined by the domain name (gov.<ccTLD>), so a gov domain found only through
    # Tranco counts as government too. "Frame" = the CT strata (gov/edu/other), mostly unranked sites.
    is_gov = lambda r: r["domain"].count(".") >= 2 and r["domain"].split(".")[-2] == "gov"
    in_frame = lambda r: any(t.split(":")[1] in ("gov", "edu", "other") for t in r["tags"] if ":" in t and t.split(":")[0] in ARAB)
    arab = [r for r in recs if is_arab(r)]
    gov = [r for r in arab if is_gov(r)]
    nongov = [r for r in arab if not is_gov(r)]
    frame_nongov = [r for r in nongov if in_frame(r)]
    P = res["pooled"]
    P["frame"] = {"domains": sum(sum(v.values()) for v in (c["frame_n"] for c in res["countries"].values())),
                  "zones": sum(c["frame_zones"] for c in res["countries"].values()),
                  "measured_domains": len(recs), "arab_domains": len(arab)}
    P["arab"] = web_block(reachable(arab))
    P["arab_nongov"] = web_block(reachable(nongov))
    P["arab_frame_nongov"] = web_block(reachable(frame_nongov))
    P["gov"] = web_block(reachable(gov))
    for b in ("baseline:longtail", "baseline:top1k", "baseline:rankmatched", "popular:arab"):
        sel = [r for r in recs if any(t.endswith(":popular") for t in r["tags"])] if b == "popular:arab" else by_tag.get(b, [])
        if sel:
            P[b] = web_block(reachable(sel))
    popular = [r for r in recs if any(t.endswith(":popular") for t in r["tags"])]
    P["popular:arab_gov"] = web_block(reachable([r for r in popular if r["domain"].split(".")[-2] == "gov"]))
    P["popular:arab_nongov"] = web_block(reachable([r for r in popular if r["domain"].split(".")[-2] != "gov"]))
    cf = [w for w in reachable(arab) if provider(w) == "Cloudflare"]
    cf_neg = [w for w in cf if not w.get("pq")]
    P["cloudflare"] = {"sites": len(cf), "pq": share(len(cf) - len(cf_neg), len(cf)), "non_pq": count(len(cf_neg)),
                       "non_pq_without_tls13": count(sum(w.get("tls_version") != "TLSv1.3" for w in cf_neg))}
    P["gov_by_country"] = {}
    for tld, name in ARAB.items():
        govt = [r for r in gov if r["domain"].endswith(f".gov.{tld}")]
        g = reachable(govt)
        n = len(g)
        cats = Counter(provider(w) for w in g)
        outside = [w for w in g if kind(provider(w)) in OUTSIDE]
        P["gov_by_country"][tld] = {
            "name": name, "reachable": n, "domains": len(govt),
            "pq": share(sum(w.get("pq") for w in g), n),
            "cdn": share(sum(kind(provider(w)) == "CDN" for w in g), n),
            "cloudflare": share(cats["Cloudflare"], n),
            "cloud": share(sum(kind(provider(w)) == "Cloud" for w in g), n),
            "microsoft": share(cats["Microsoft"], n),
            "cdn_or_cloud": share(sum(kind(provider(w)) in ("CDN", "Cloud") for w in g), n),
            "outside_pq": share(sum(w.get("pq") for w in outside), len(outside)),
            "outside_mix": pct_dist(Counter(kind(provider(w)) for w in outside), len(outside)),
            "tls13": share(sum(w.get("tls_version") == "TLSv1.3" for w in g), n),
            "unreachable_timeouts": count(sum("timed out" in (r["web"].get("error") or "") for r in govt
                                              if not r["web"].get("reachable"))),
        }
    P["gov_outside_networks"] = pct_dist(Counter(kind(provider(w)) for w in reachable(gov)
                                                 if kind(provider(w)) in OUTSIDE), sum(kind(provider(w)) in OUTSIDE for w in reachable(gov)))
    P["gov_mail"] = mail_block(gov, probed)
    P["gov_mail_by_country"] = {tld: mail_block([r for r in gov if r["domain"].endswith(f".gov.{tld}")], probed) for tld in ARAB}
    P["edu_mail_microsoft_pct"] = {tld: mail_block(by_tag.get(f"{tld}:edu", []), probed)["mx_provider"].get("Microsoft")
                                   for tld in ARAB}
    res["pooled"] = P
    json.dump(res, open(a.out, "w"), indent=2)
    write_md(res, a.md)


def write_md(res: dict, path: str):
    def c(x):
        return "–" if not x else f"{x['pct']}% [{x['ci95'][0]}–{x['ci95'][1]}] (n={x['n']})"
    P, meta = res["pooled"], res["meta"]
    md = [f"# Wave {meta['wave']} results ({meta['measured_at'][:10]})", "",
          f"Frame: {P['frame']['domains']:,} domains in {P['frame']['zones']} zones "
          f"(snapshot {meta.get('frame_definition', {}).get('valid_on', '?')}); measured {P['frame']['measured_domains']:,} domains.", "",
          "## Countries (weighted)", "", "| Country | Frame gov/edu/other | Web ML-KEM |", "|---|---|---|"]
    for t, x in res["countries"].items():
        e, f = x["web_pq_estimate"], x["frame_n"]
        md.append(f"| {x['name']} | {f.get('gov', 0)}/{f.get('edu', 0)}/{f.get('other', 0)} | "
                  f"{(str(e['pct']) + '% [' + str(e['ci95'][0]) + '–' + str(e['ci95'][1]) + ']') if e else '–'} |")
    md += ["", "## Pooled comparison", "",
           "| Population | Reachable | ML-KEM | On CDN or cloud | Outside CDN/cloud: ML-KEM | ...lacking TLS 1.3 |", "|---|---|---|---|---|---|"]
    for key, label in (("arab", "Arab, all measured (CT frame strata + popular)"),
                       ("arab_frame_nongov", "Arab CT frame, non-government (mostly unranked)"),
                       ("gov", "Arab government (gov.* domains)"),
                       ("popular:arab_nongov", "Arab popular, non-government"), ("popular:arab_gov", "Arab popular, government"),
                       ("popular:arab", "Arab, popular (Tranco)"), ("baseline:rankmatched", "Global, rank-matched to Arab popular"),
                       ("baseline:longtail", "Global long-tail (ranks 100k–1M)"), ("baseline:top1k", "Global top 1,000")):
        if key in P and not P[key].get("suppressed"):
            b = P[key]
            md.append(f"| {label} | {b['reachable']} | {c(b['pq'])} | {c(b['cdn_or_cloud'])} | "
                      f"{c(b['outside_cdn_cloud']['pq'])} | {c(b['outside_cdn_cloud']['no_tls13'])} |")
    md += ["", "## ML-KEM support by provider (Arab sites)", "", "| Provider | Sites | ML-KEM |", "|---|---|---|"]
    for name, x in P["arab"]["pq_rate_by_provider"].items():
        if x:
            md.append(f"| {name} ({kind(name)}) | {x['n']} | {x['pct']}% [{x['ci95'][0]}–{x['ci95'][1]}] |")
    md += ["", "## Government by country", "",
           "| Country | Reachable | ML-KEM | CDN | of which Cloudflare | Cloud | of which Microsoft | Outside CDN/cloud: ML-KEM | TLS 1.3 |",
           "|---|---|---|---|---|---|---|---|---|"]
    for t, g in P["gov_by_country"].items():
        p = lambda x: f"{x['pct']}%" if x else "–"
        md.append(f"| {g['name']} | {g['reachable']}/{g['domains']} | {c(g['pq'])} | {p(g['cdn'])} | {p(g['cloudflare'])} | "
                  f"{p(g['cloud'])} | {p(g['microsoft'])} | {c(g['outside_pq'])} | {p(g['tls13'])} |")
    md += ["", "## Government mail (primary MX)", "", "| Country | Domains with MX | MX by kind | Mail-security gateways |", "|---|---|---|---|"]
    for t, m in P["gov_mail_by_country"].items():
        md.append(f"| {ARAB[t]} | {c(m['with_mx'])} | " + ", ".join(f"{k} {v}%" for k, v in m["mx_kind"].items()) +
                  " | " + ", ".join(f"{k} {v}" for k, v in m["mail_security_domains"].items()) + " |")
    md += ["", "## All groups", "", "| Group | Reachable | ML-KEM | On CDN | On cloud | Outside: ML-KEM | TLS 1.3 |", "|---|---|---|---|---|---|---|"]
    for tag, g in res["groups"].items():
        w = g["web"]
        if w.get("suppressed"):
            md.append(f"| {tag} | {w['reachable']} | suppressed (n<{MIN_CELL}) | | | | |")
            continue
        md.append(f"| {tag} | {w['reachable']}/{g['domains']} | {c(w['pq'])} | {c(w['by_kind']['CDN']['share'])} | "
                  f"{c(w['by_kind']['Cloud']['share'])} | {c(w['outside_cdn_cloud']['pq'])} | {c(w['tls13'])} |")
    open(path, "w").write("\n".join(md) + "\n")


if __name__ == "__main__":
    main()
