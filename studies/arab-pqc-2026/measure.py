"""Wave measurement: post-quantum key-exchange support on the web (HTTPS) and email (SMTP STARTTLS)
for Arab ccTLDs plus two global baselines. Writes PRIVATE per-domain JSONL; analyze.py publishes
aggregates only.

Sampling (fixed seed, recorded in the output):
  * per country, strata from the CT frame: gov (census), edu (census), other (simple random sample, cap N)
  * popular: every ccTLD domain in the Tranco top 1M (tagged; may overlap the strata)
  * baseline:longtail  random sample from Tranco ranks 100,001-1,000,000, excluding the six ccTLDs
  * baseline:top1k     Tranco ranks 1-1,000

Per domain:
  web   port 443 on the apex, else www.<domain>: one TLS handshake + one HelloRetryRequest probe per group
  mail  highest-priority MX (lowest preference, ties broken alphabetically), port 25, EHLO + STARTTLS,
        then the same probes. Results are cached per MX host, so shared providers are contacted once.
        No MAIL FROM is sent and no message is delivered.
  hosting   IP -> origin ASN (Team Cymru bulk whois), mapped to provider buckets in analyze.py

    python measure.py --frame frame.json --tranco top-1m.csv --wave 1 --raw raw_w1.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import dns.exception
import dns.resolver

from kemprobe.certs import inspect_cert
from kemprobe.tls import scan_tls

# Same four groups as Loizou & Ghadafi (2026), plus the legacy Kyber draft for context.
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x0202: "MLKEM1024", 0x11ED: "SecP384r1MLKEM1024"}
PROBE = list(PQ_GROUPS) + [0x6399]
CCTLDS = ["lb", "jo", "ae", "sa", "qa", "eg"]
SEED = 20261205


def stratum(domain: str) -> str:
    sld = domain.split(".")[-2] if domain.count(".") >= 2 else ""
    return {"gov": "gov", "edu": "edu", "ac": "edu"}.get(sld, "other")


def ip_of(host: str) -> str | None:
    try:
        return socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)[0][4][0]
    except OSError:
        return None


def tls_record(r) -> dict:
    try:  # a malformed certificate (e.g. a negative serial) must not abort the whole run
        leaf = inspect_cert(r.cert_der) if r.cert_der else None
    except Exception:  # noqa: BLE001
        leaf = None
    return {
        "reachable": r.reachable, "tls_version": r.tls_version,
        "pq": any(g in r.groups for g in PQ_GROUPS.values()),
        "groups": r.groups, "kyber_draft": "X25519Kyber768Draft00" in r.groups,
        "cert_key": leaf.key_type.split("-")[0] if leaf else None, "cert_bits": leaf.key_bits if leaf else None,
        "error": (r.error or "")[:160] or None,
    }


def web(domain: str, timeout: float) -> dict:
    for host in (domain, f"www.{domain}"):
        r = scan_tls(host, 443, timeout, groups=PROBE)
        if r.reachable:
            return {"host": host, "ip": ip_of(host), **tls_record(r)}
    return {"host": domain, "reachable": False, "error": (r.error or "")[:160]}


def primary_mx(domain: str, resolver) -> dict:
    try:
        ans = resolver.resolve(domain, "MX")
    except dns.resolver.NXDOMAIN:
        return {"mx_status": "nxdomain"}
    except dns.resolver.NoAnswer:
        return {"mx_status": "no_mx"}
    except (dns.exception.DNSException, OSError) as e:
        return {"mx_status": f"dns_error:{type(e).__name__}"}
    recs = sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in ans)
    if not recs or recs[0][1] in ("", "."):
        return {"mx_status": "null_mx"}
    return {"mx_status": "ok", "mx": recs[0][1], "mx_count": len(recs)}


class MailCache:
    def __init__(self, timeout: float):
        self.timeout, self.cache, self.lock = timeout, {}, threading.Lock()

    def probe(self, host: str) -> dict:
        with self.lock:
            ev = self.cache.get(host)
            if ev is None:
                ev = self.cache[host] = threading.Event()
                owner = True
            else:
                owner = False
        if owner:
            # The owner MUST always publish a result and release the waiters, even if the probe
            # raises something unexpected (e.g. ValueError on a malformed SMTP reply); otherwise every
            # other domain sharing this MX would block forever.
            rec = {"reachable": False, "starttls": None, "pq": False, "error": "probe aborted"}
            try:
                r = scan_tls(host, 25, self.timeout, groups=PROBE, starttls="smtp")
                rec = {"ip": ip_of(host), "starttls": r.starttls_offered, **tls_record(r)}
            except Exception as e:  # noqa: BLE001
                rec["error"] = f"probe crashed: {type(e).__name__}: {e}"[:160]
            finally:
                self.cache[host + "#"] = rec
                ev.set()
        elif not ev.wait(timeout=self.timeout * (len(PROBE) + 2)):
            return {"reachable": False, "pq": False, "error": "timed out waiting for shared MX probe"}
        return self.cache[host + "#"]


def cymru_asn(ips: list[str]) -> dict:
    """Bulk IP -> (asn, as_name, cc) via whois.cymru.com:43."""
    out = {}
    for i in range(0, len(ips), 5000):
        chunk = ips[i:i + 5000]
        q = "begin\nverbose\n" + "\n".join(chunk) + "\nend\n"
        with socket.create_connection(("whois.cymru.com", 43), timeout=120) as s:
            s.sendall(q.encode())
            buf = b""
            while True:
                b = s.recv(65536)
                if not b:
                    break
                buf += b
        for line in buf.decode(errors="replace").splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 7 and parts[0].isdigit():
                out[parts[1]] = {"asn": int(parts[0]), "as_name": parts[6], "as_cc": parts[3]}
    return out


def build_sample(frame: dict, ranked: list[str], cap: int, baseline_n: int, top_n: int = 1000) -> dict[str, set[str]]:
    # Independent, named random streams: a sample never shifts because another frame changed.
    stream = lambda name: random.Random(f"{SEED}:{name}")
    tags: dict[str, set[str]] = {}
    add = lambda d, t: tags.setdefault(d, set()).add(t)
    for tld in CCTLDS:
        doms = frame.get(tld, {}).get("domains", [])
        by = {"gov": [], "edu": [], "other": []}
        for d in doms:
            by[stratum(d)].append(d)
        for s in ("gov", "edu"):
            for d in by[s]:
                add(d, f"{tld}:{s}")
        other = sorted(by["other"])
        for d in (other if len(other) <= cap else stream(f"{tld}:other").sample(other, cap)):
            add(d, f"{tld}:other")
        for d in ranked:
            if d.endswith("." + tld):
                add(d, f"{tld}:popular")
    longtail = [d for d in ranked[100_000:] if d.rsplit(".", 1)[-1] not in CCTLDS]
    for d in stream("baseline:longtail").sample(longtail, baseline_n):
        add(d, "baseline:longtail")
    for d in ranked[:top_n]:
        add(d, "baseline:top1k")
    # Rank-matched baseline: for every Arab ccTLD domain in the Tranco list, the nearest-ranked
    # non-Arab domain (search r+1, r-1, r+2, ...), each used once. Deterministic, no randomness.
    is_arab = lambda d: d.rsplit(".", 1)[-1] in CCTLDS
    used = set()
    for i, d in enumerate(ranked):
        if not is_arab(d):
            continue
        for off in range(1, 1000):
            j = next((k for k in (i + off, i - off) if 0 <= k < len(ranked) and not is_arab(ranked[k])
                      and ranked[k] not in used), None)
            if j is not None:
                used.add(ranked[j])
                add(ranked[j], "baseline:rankmatched")
                break
    return tags


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--frame", required=True)
    ap.add_argument("--tranco", required=True)
    ap.add_argument("--raw", required=True)
    ap.add_argument("--wave", required=True)
    ap.add_argument("--reuse", help="earlier raw file: domains measured there are not re-probed (retagged under the new sample)")
    ap.add_argument("--cap", type=int, default=1500, help="max sampled 'other' domains per country")
    ap.add_argument("--baseline", type=int, default=3000)
    ap.add_argument("--top", type=int, default=1000, help="Tranco top-N reference baseline (0 to skip)")
    ap.add_argument("--workers", type=int, default=64)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--mail-timeout", type=float, default=15.0)
    ap.add_argument("--smtp-probe", action="store_true",
                    help="probe MX hosts on port 25. Only from a clean-reputation vantage point: residential IPs are "
                         "rejected at the greeting (554) and mass port-25 probing from them can get the IP blocklisted")
    a = ap.parse_args()

    frame = json.load(open(a.frame))
    ranked = [l.strip().split(",", 1)[1] for l in open(a.tranco) if "," in l]
    tags = build_sample(frame, ranked, a.cap, a.baseline, a.top)
    reused = {}
    if a.reuse:
        for line in open(a.reuse):
            r = json.loads(line)
            if "domain" in r and r["domain"] in tags:
                reused[r["domain"]] = r
    todo = sorted(d for d in tags if d not in reused)
    print(f"{len(tags)} domains in sample: {len(reused)} reused, {len(todo)} to measure", flush=True)

    resolver = dns.resolver.Resolver()
    resolver.timeout, resolver.lifetime = 4, 8
    mail = MailCache(a.mail_timeout)
    done = [0]
    t0 = time.time()

    def one(d):
        rec = {"domain": d, "tags": sorted(tags[d]), "web": web(d, a.timeout)}
        mx = primary_mx(d, resolver)
        probe = a.smtp_probe and mx.get("mx_status") == "ok"
        rec["mail"] = {**mx, **({"ip": ip_of(mx["mx"])} if mx.get("mx_status") == "ok" else {}),
                       **(mail.probe(mx["mx"]) if probe else {})}
        done[0] += 1
        if done[0] % 500 == 0:
            print(f"  {done[0]}/{len(todo)} in {round(time.time() - t0)}s", flush=True)
        return rec

    with ThreadPoolExecutor(a.workers) as pool:
        recs = list(pool.map(one, todo))

    ips = sorted({ip for r in recs for ip in (r["web"].get("ip"), r["mail"].get("ip")) if ip})
    for d, r in reused.items():
        r["tags"] = sorted(tags[d])
        r["reused"] = True
    recs += list(reused.values())
    print(f"ASN lookup for {len(ips)} IPs", flush=True)
    try:
        asn = cymru_asn(ips)
    except OSError as e:
        print("ASN lookup failed:", e, flush=True)
        asn = {}
    meta = {"wave": a.wave, "measured_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "seed": SEED, "smtp_probe": a.smtp_probe, "reused_from": os.path.basename(a.reuse) if a.reuse else None, "reused_n": len(reused), "cap": a.cap, "baseline_n": a.baseline, "top_n": a.top,
            "frame_definition": frame.get("_meta", {}),
            "frame_methods": {t: {k: v for k, v in frame.get(t, {}).items() if k not in ("domains", "per_zone_domains")} | {"n": len(frame.get(t, {}).get("domains", []))} for t in CCTLDS}}
    with open(a.raw, "w") as f:
        f.write(json.dumps({"meta": meta}) + "\n")
        for r in recs:
            for side in ("web", "mail"):
                if r[side].get("ip") in asn:
                    r[side].update(asn[r[side]["ip"]])
            f.write(json.dumps(r) + "\n")
    print(f"done in {round(time.time() - t0)}s", flush=True)


if __name__ == "__main__":
    main()
