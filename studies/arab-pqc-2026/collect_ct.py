"""Build the sampling frame: registrable domains under each ccTLD that have a currently
valid certificate in Certificate Transparency logs (crt.sh public read-only Postgres).

SNAPSHOT DATE. crt.sh's public guest servers are read replicas that lag the primary by weeks
(44-46 days on 5 Dec 2026), and different replicas lag by different amounts. A frame defined as
"valid now" therefore varies between queries. We define it at a fixed snapshot date that every
replica already contains: certificates *issued before* and *still valid on* --valid-on. Check the
lag with:  select now() - pg_last_xact_replay_timestamp();  and pick a date older than the largest lag.

Queries run per second-level zone (gov, edu, com, ...), each over subject CN + SAN dNSName,
falling back to CN only when a zone exceeds crt.sh's server-side time limit. The method used per
zone is recorded and reported in the paper.

    python collect_ct.py frame.json lb jo ae sa qa eg
"""
from __future__ import annotations

import json
import sys
import time
from datetime import date, datetime, timedelta

import psycopg
import tldextract

EXTRACT = tldextract.TLDExtract(suffix_list_urls=())  # bundled Public Suffix List snapshot, offline
ZONES = {  # second-level zones queried per ccTLD
    "lb": ["gov", "edu", "org", "net", "com"],
    "jo": ["gov", "edu", "org", "net", "com", "mil", "name", "sch"],
    "ae": ["gov", "ac", "co", "net", "org", "sch", "mil"],
    "sa": ["gov", "edu", "org", "net", "com", "med", "sch", "pub"],
    "qa": ["gov", "edu", "org", "net", "com", "sch", "mil", "name"],
    "eg": ["gov", "edu", "org", "net", "com", "sci", "eun", "mil"],
}
SQL = """SELECT DISTINCT lower(cai.NAME_VALUE) FROM certificate_and_identities cai
 WHERE plainto_tsquery('certwatch', %(token)s) @@ identities(cai.CERTIFICATE)
   AND cai.NAME_VALUE ILIKE %(like)s AND cai.NAME_TYPE = ANY(%(types)s)
   AND coalesce(x509_notafter(cai.CERTIFICATE), 'infinity'::timestamp) >= %(valid_on)s::timestamp
   AND x509_notbefore(cai.CERTIFICATE) < %(valid_on)s::timestamp"""
CN, SAN = "2.5.4.3", "san:dNSName"


def registrable(names, tld):
    out = set()
    for (n,) in names:
        n = n.lstrip("*.").strip(".")
        e = EXTRACT(n)
        if e.domain and e.suffix.split(".")[-1] == tld and not e.is_private:
            out.add(f"{e.domain}.{e.suffix}")
    return out


VALID_ON = {"date": date.today().isoformat()}   # set from --valid-on; every query uses the same fixed date


def run(conn, token, like, types):
    return conn.execute(SQL, {"token": token, "like": like, "types": types, "valid_on": VALID_ON["date"]}).fetchall()


WINDOWED_SQL = SQL + """
   AND coalesce(x509_notafter(cai.CERTIFICATE), 'infinity'::timestamp) >= %(lo)s::timestamp
   AND coalesce(x509_notafter(cai.CERTIFICATE), 'infinity'::timestamp) <  %(hi)s::timestamp"""


def query_windowed(zone: str, tld: str, types: list[str], start: date) -> tuple[set[str], int]:
    """crt.sh's certificate table is range-partitioned on notAfter. Filtering on that exact expression
    lets PostgreSQL prune every expired partition, and splitting the remaining validity period into
    windows keeps each query under the 30 s server limit. Windows that still time out are bisected."""
    edges = [start] + [d for d in (date(2026, 11, 1), date(2027, 1, 1), date(2027, 4, 1), date(2027, 7, 1),
                                   date(2027, 10, 1), date(2028, 1, 1)) if d > start]
    todo = [(edges[i], edges[i + 1]) for i in range(len(edges) - 1)] + [(date(2028, 1, 1), None)]
    names, queries = set(), 0
    while todo:
        lo, hi = todo.pop(0)
        params = {"token": zone, "like": f"%.{zone}", "types": types, "valid_on": start.isoformat(),
                  "lo": lo.isoformat(), "hi": hi.isoformat() if hi else "infinity"}
        for attempt in range(3):
            try:
                with psycopg.connect("host=crt.sh port=5432 dbname=certwatch user=guest", autocommit=True, connect_timeout=30) as c:
                    names |= {r[0] for r in c.execute(WINDOWED_SQL, params).fetchall()}
                queries += 1
                break
            except psycopg.errors.QueryCanceled:
                if hi is None or (hi - lo).days <= 2:
                    raise
                mid = lo + (hi - lo) / 2
                todo[:0] = [(lo, mid), (mid, hi)]
                break
            except psycopg.OperationalError:
                time.sleep(15)
        else:
            raise RuntimeError(f"{zone} window {lo}..{hi} failed 3 times")
    return registrable([(n,) for n in names], tld), queries


def query_zone(zone: str, tld: str, types: list[str]) -> set[str]:
    """One zone per fresh connection: crt.sh's pooler drops long or idle sessions."""
    with psycopg.connect("host=crt.sh port=5432 dbname=certwatch user=guest", autocommit=True, connect_timeout=30) as c:
        return registrable(run(c, zone, f"%.{zone}", types), tld)


def collect_zone(zone: str, tld: str, start: date) -> tuple[set[str], dict]:
    """CN+SAN in one query; if that hits the time limit, CN+SAN in expiry windows; CN-only windows last."""
    for attempt in range(3):
        try:
            got = query_zone(zone, tld, [CN, SAN])
            return got, {"method": "cn+san", "n": len(got)}
        except psycopg.errors.QueryCanceled:
            break
        except psycopg.Error as e:
            print(f"  {zone} attempt {attempt + 1}: {str(e).splitlines()[0][:70]}", flush=True)
            time.sleep(20)
    for method, types in (("cn+san windowed", [CN, SAN]), ("cn windowed", [CN])):
        try:
            got, q = query_windowed(zone, tld, types, start)
            return got, {"method": method, "n": len(got), "queries": q}
        except (psycopg.Error, RuntimeError) as e:
            print(f"  {zone} {method} failed: {str(e).splitlines()[0][:70]}", flush=True)
    return set(), {"method": "failed", "n": 0}


def collect(tld: str, start: date, only: set[str] | None = None, prev: dict | None = None) -> dict:
    """Whole ccTLD, or (with `only`) just re-collect the named zones and keep the others from `prev`.
    Names registered directly under the ccTLD (e.g. example.ae) are covered by the Tranco group instead."""
    t0 = time.time()
    zones = dict(prev.get("zones", {})) if prev else {}
    per_zone = dict(prev.get("per_zone_domains", {})) if prev else {}
    for z in ZONES[tld]:
        zone = f"{z}.{tld}"
        if only is not None and zone not in only:
            continue
        got, info = collect_zone(zone, tld, start)
        zones[zone], per_zone[zone] = info, sorted(got)
        print(f"  {zone}: {info['n']} via {info['method']}", flush=True)
    if prev and "per_zone_domains" not in prev:   # wave-1 frames stored only the union
        kept = set(prev.get("domains", []))
        for zone in (only or set()):
            kept = {d for d in kept if not d.endswith("." + zone)}
        doms = kept | {d for zone in (only or set()) for d in per_zone.get(zone, [])}
    else:
        doms = {d for v in per_zone.values() for d in v}
    return {"method": "per-zone", "zones": zones, "per_zone_domains": per_zone,
            "domains": sorted(doms), "seconds": round(time.time() - t0)}


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("frame")
    ap.add_argument("tlds", nargs="*")
    ap.add_argument("--zones", help="comma-separated zones to re-collect in an existing frame, e.g. com.lb,com.sa")
    ap.add_argument("--valid-on", required=True,
                    help="snapshot date: certificates issued before and valid on this date (older than the replica lag)")
    a = ap.parse_args()
    start = datetime.fromisoformat(a.valid_on).date()
    VALID_ON["date"] = start.isoformat()
    try:
        frame = json.load(open(a.frame))
    except FileNotFoundError:
        frame = {}
    with psycopg.connect("host=crt.sh port=5432 dbname=certwatch user=guest", autocommit=True, connect_timeout=30) as c:
        lag = c.execute("select now() - pg_last_xact_replay_timestamp()").fetchone()[0]
    frame.setdefault("_meta", {}).setdefault("replica_lag_seen", []).append(str(lag).split(".")[0])
    frame["_meta"]["valid_on"] = a.valid_on
    frame["_meta"]["definition"] = "registrable domains with a CT-logged certificate issued before and valid on valid_on"
    print(f"replica lag {lag}; snapshot {a.valid_on}", flush=True)
    if a.zones:
        only = set(a.zones.split(","))
        for tld in sorted({z.rsplit(".", 1)[1] for z in only}):
            frame[tld] = collect(tld, start, {z for z in only if z.endswith("." + tld)}, frame.get(tld))
            print(f"{tld}: {len(frame[tld]['domains'])} domains", flush=True)
            json.dump(frame, open(a.frame, "w"), indent=1)
    for tld in a.tlds:
        if tld in frame:
            continue
        frame[tld] = collect(tld, start)
        print(f"{tld}: {len(frame[tld]['domains'])} domains via per-zone in {frame[tld]['seconds']}s", flush=True)
        json.dump(frame, open(a.frame, "w"), indent=1)
