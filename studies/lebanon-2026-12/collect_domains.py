"""Collect Lebanese registered domains that have a currently valid certificate in CT logs.

Uses crt.sh's public read-only Postgres (guest access). One website per registered domain
(e.g. foo.gov.lb), so internal hostnames are never scanned.

    pip install "psycopg[binary]"
    python collect_domains.py lb_domains.json
"""
import json
import re
import sys

import psycopg

QUERY = """SELECT DISTINCT lower(cai.NAME_VALUE) FROM certificate_and_identities cai
 WHERE plainto_tsquery('certwatch', %(z)s) @@ identities(cai.CERTIFICATE)
   AND cai.NAME_VALUE ILIKE %(like)s AND cai.NAME_TYPE = ANY(%(types)s)
   AND x509_notAfter(cai.CERTIFICATE) >= now()"""


def main(path: str) -> None:
    out = {}
    with psycopg.connect("host=crt.sh port=5432 dbname=certwatch user=guest", autocommit=True, connect_timeout=20) as c:
        c.execute("SET statement_timeout = '600s'")
        for z in ["gov", "edu", "org", "net", "com"]:
            types = ["2.5.4.3"] if z == "com" else ["2.5.4.3", "san:dNSName"]  # com.lb is large: CN only
            rows = c.execute(QUERY, {"z": f"{z}.lb", "like": f"%.{z}.lb", "types": types}).fetchall()
            regs = {".".join(n.lstrip("*.").split(".")[-3:]) for (n,) in rows}
            out[z] = sorted(r for r in regs if re.fullmatch(rf"[a-z0-9-]+\.{z}\.lb", r))
            print(z, len(out[z]))
    json.dump(out, open(path, "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1])
