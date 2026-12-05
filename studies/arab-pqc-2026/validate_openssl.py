"""Independent validation: re-classify a random sample with OpenSSL (>= 3.5) doing a REAL ML-KEM handshake.

kemprobe infers support from a HelloRetryRequest without completing a handshake. Here OpenSSL
offers only the four ML-KEM groups and must complete a full TLS 1.3 key exchange, a different
implementation and method. Outputs agreement and Cohen's kappa only (no domain names).

    python validate_openssl.py raw_w1_v3.jsonl --openssl /usr/local/opt/openssl@3/bin/openssl --out validation_w1.json
"""
from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from analyze import ARAB, OUTSIDE, kind, provider, wilson

GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:MLKEM1024:SecP384r1MLKEM1024"


REASONS = Counter()


def openssl_pq(openssl: str, host: str, timeout: int = 15) -> bool | None:
    """True/False if OpenSSL completes/refuses an ML-KEM-only handshake; None if inconclusive.
    Each verdict's reason is counted in REASONS so the paper can report how verdicts were reached."""
    try:
        r = subprocess.run([openssl, "s_client", "-connect", f"{host}:443", "-servername", host,
                            "-groups", GROUPS, "-brief"], input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        REASONS["inconclusive: timeout"] += 1
        return None
    out = (r.stdout + r.stderr).decode(errors="replace")
    if "Negotiated TLS1.3 group: " in out:
        grp = out.split("Negotiated TLS1.3 group: ")[1].split()[0]
        if grp in GROUPS.split(":"):
            REASONS["positive: ML-KEM group negotiated"] += 1
            return True
    if re.search(r"Protocol version: (TLSv1\.[012]|TLSv1)\s", out):
        REASONS["negative: completed with TLS <= 1.2 (no ML-KEM possible)"] += 1
        return False
    if "alert handshake failure" in out or "no suitable key share" in out or "alert protocol version" in out \
            or "wrong version number" in out or "unsupported protocol" in out:
        REASONS["negative: server refused (alert)"] += 1
        return False
    if "unexpected eof while reading" in out:
        REASONS["negative: server closed the connection without an alert"] += 1
        return False
    REASONS["inconclusive: other"] += 1
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("--openssl", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--n", type=int, default=150, help="sites per stratum")
    a = ap.parse_args()
    ver = subprocess.run([a.openssl, "version"], capture_output=True, text=True).stdout.strip()
    recs = [json.loads(l) for l in open(a.raw).read().splitlines()[1:]]
    arab = [r["web"] for r in recs if any(t.split(":")[0] in ARAB for t in r["tags"]) and r["web"].get("reachable")]
    rng = random.Random("20261205:validation")
    strata = {
        "positive, on CDN/cloud": [w for w in arab if w["pq"] and kind(provider(w)) not in OUTSIDE],
        "positive, outside CDN/cloud": [w for w in arab if w["pq"] and kind(provider(w)) in OUTSIDE],
        "negative, TLS 1.3": [w for w in arab if not w["pq"] and w.get("tls_version") == "TLSv1.3"],
        "negative, below TLS 1.3": [w for w in arab if not w["pq"] and w.get("tls_version") != "TLSv1.3"],
    }
    sample = [(s, w) for s, pool in strata.items() for w in rng.sample(pool, min(a.n, len(pool)))]
    with ThreadPoolExecutor(24) as p:
        verdicts = list(p.map(lambda sw: openssl_pq(a.openssl, sw[1]["host"]), sample))

    res = {"openssl": ver, "groups_offered": GROUPS, "per_stratum": {}, "overall": {}}
    tab = Counter()
    for (s, w), v in zip(sample, verdicts):
        tab[(s, w["pq"], v)] += 1
    for s in strata:
        rows = {k[2]: c for k, c in tab.items() if k[0] == s}
        n_conc = rows.get(True, 0) + rows.get(False, 0)
        exp = s.startswith("positive")
        agree = rows.get(exp, 0)
        res["per_stratum"][s] = {"sampled": sum(rows.values()), "conclusive": n_conc, "agree": agree,
                                 "disagree": n_conc - agree, "inconclusive": rows.get(None, 0),
                                 "agreement": wilson(agree, n_conc)}
    # overall agreement and Cohen's kappa on conclusive pairs
    pairs = [(w["pq"], v) for (s, w), v in zip(sample, verdicts) if v is not None]
    n = len(pairs)
    po = sum(a_ == b_ for a_, b_ in pairs) / n
    pa = sum(a_ for a_, _ in pairs) / n
    pb = sum(b_ for _, b_ in pairs) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    res["overall"] = {"conclusive_pairs": n, "agreement": wilson(sum(a_ == b_ for a_, b_ in pairs), n),
                      "cohens_kappa": round((po - pe) / (1 - pe), 3),
                      "kemprobe_pos_openssl_neg": sum(a_ and not b_ for a_, b_ in pairs),
                      "kemprobe_neg_openssl_pos": sum(b_ and not a_ for a_, b_ in pairs)}
    res["verdict_reasons"] = dict(REASONS.most_common())
    json.dump(res, open(a.out, "w"), indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
