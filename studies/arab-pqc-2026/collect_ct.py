"""Build the sampling frame: registrable domains under each ccTLD that have a currently
valid certificate in Certificate Transparency logs (crt.sh public read-only Postgres).

Queries run per second-level zone (gov, edu, com, ...), each over subject CN + SAN dNSName,
falling back to CN only when a zone exceeds crt.sh's server-side time limit. The method used per
zone is recorded and reported in the paper.

    python collect_ct.py frame.json lb jo ae sa qa eg
"""
from __future__ import annotations

import json
import sys
import time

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
   AND x509_notAfter(cai.CERTIFICATE) >= now()"""
CN, SAN = "2.5.4.3", "san:dNSName"


def registrable(names, tld):
    out = set()
    for (n,) in names:
        n = n.lstrip("*.").strip(".")
        e = EXTRACT(n)
        if e.domain and e.suffix.split(".")[-1] == tld and not e.is_private:
            out.add(f"{e.domain}.{e.suffix}")
    return out


def run(conn, token, like, types):
    return conn.execute(SQL, {"token": token, "like": like, "types": types}).fetchall()


def query_zone(zone: str, tld: str, types: list[str]) -> set[str]:
    """One zone per fresh connection: crt.sh's pooler drops long or idle sessions."""
    with psycopg.connect("host=crt.sh port=5432 dbname=certwatch user=guest", autocommit=True, connect_timeout=30) as c:
        return registrable(run(c, zone, f"%.{zone}", types), tld)


def collect(tld: str) -> dict:
    """Per second-level zone, CN+SAN first, CN only if that times out. Whole-ccTLD queries
    (needed for names registered directly under the ccTLD, e.g. example.ae) exceed crt.sh's
    server-side time limit, so direct registrations are covered by the Tranco 'popular' group instead."""
    t0, doms, methods = time.time(), set(), {}
    for z in ZONES[tld]:
        zone = f"{z}.{tld}"
        for method, types in (("cn+san", [CN, SAN]), ("cn", [CN])):
            got = None
            for attempt in range(3):
                try:
                    got = query_zone(zone, tld, types)
                    break
                except psycopg.errors.QueryCanceled:
                    break                      # too big for this method; try the cheaper one
                except psycopg.Error as e:
                    print(f"  {zone} {method} attempt {attempt + 1}: {str(e).splitlines()[0][:70]}", flush=True)
                    time.sleep(20)
            if got is not None:
                doms |= got
                methods[zone] = {"method": method, "n": len(got)}
                print(f"  {zone}: {len(got)} via {method}", flush=True)
                break
        else:
            methods[zone] = {"method": "failed", "n": 0}
            print(f"  {zone}: FAILED", flush=True)
    return {"method": "per-zone", "zones": methods, "domains": sorted(doms), "seconds": round(time.time() - t0)}


if __name__ == "__main__":
    path, tlds = sys.argv[1], sys.argv[2:]
    try:
        frame = json.load(open(path))
    except FileNotFoundError:
        frame = {}
    for tld in tlds:
        if tld in frame:
            continue
        frame[tld] = collect(tld)
        r = frame[tld]
        print(f"{tld}: {len(r.get('domains', []))} domains via {r.get('method')} in {r.get('seconds')}s", flush=True)
        json.dump(frame, open(path, "w"), indent=1)
