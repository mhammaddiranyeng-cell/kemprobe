"""Turn raw probe results into a crypto inventory with risk findings."""
from __future__ import annotations

import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from .certs import CertInfo, inspect_cert
from .ssh import SshResult, scan_ssh
from .tls import TlsResult, scan_tls

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "ok": 4}
QUANTUM_VULNERABLE_HOSTKEYS = ("ssh-rsa", "rsa-sha2", "ecdsa-sha2", "ssh-ed25519", "ssh-dss")


@dataclass
class Finding:
    risk: str
    area: str
    message: str


@dataclass
class Asset:
    target: str
    service: str
    reachable: bool
    details: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def risk(self) -> str:
        return min((f.risk for f in self.findings), key=RISK_ORDER.get, default="ok")


def assess_tls(r: TlsResult) -> Asset:
    a = Asset(f"{r.host}:{r.port}", "tls", r.reachable)
    if not r.reachable:
        a.findings.append(Finding("low", "reachability", f"not reachable: {r.error}"))
        return a
    cert: CertInfo | None = inspect_cert(r.cert_der) if r.cert_der else None
    chain = [inspect_cert(d) for d in r.chain_der] or ([cert] if cert else [])
    a.details = {"tls_version": r.tls_version, "groups": r.groups, "pq_groups": r.pq_groups,
                 "certificate": asdict(cert) if cert else None, "chain": [asdict(c) for c in chain]}
    if r.pq_groups:
        a.findings.append(Finding("ok", "key-exchange", f"PQ hybrid key exchange supported: {', '.join(r.pq_groups)}"))
    else:
        a.findings.append(Finding("high", "key-exchange",
                                  "No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later"))
    if r.tls_version not in ("TLSv1.3",):
        a.findings.append(Finding("medium", "protocol", f"Negotiated {r.tls_version}; ML-KEM requires TLS 1.3"))
    if cert:
        if cert.key_type == "RSA" and (cert.key_bits or 0) < 2048:
            a.findings.append(Finding("critical", "certificate", f"RSA-{cert.key_bits} key is weak even classically"))
        for i, c in enumerate(chain[1:], 1):
            if c.key_type in ("RSA", "DSA") and (c.key_bits or 0) < 2048:
                a.findings.append(Finding("critical", "chain", f"Chain cert #{i} ({c.subject}) uses {c.key_type}-{c.key_bits}"))
            if "sha1" in c.signature_algorithm.lower() or "md5" in c.signature_algorithm.lower():
                a.findings.append(Finding("high", "chain", f"Chain cert #{i} ({c.subject}) is signed with {c.signature_algorithm}"))
        if len(chain) > 1 and not any(c.quantum_safe for c in chain):
            path = " ← ".join(f"{c.key_type}{'-' + str(c.key_bits) if c.key_type == 'RSA' else ''}" for c in chain)
            a.findings.append(Finding("medium", "chain", f"Every certificate in the served chain is quantum-vulnerable: {path}"))
        if not cert.quantum_safe and len(chain) <= 1:
            a.findings.append(Finding("medium", "certificate",
                                      f"{cert.signature_algorithm} / {cert.key_type} signature is quantum-vulnerable; plan ML-DSA migration"))
    return a


def assess_ssh(r: SshResult) -> Asset:
    a = Asset(f"{r.host}:{r.port}", "ssh", r.reachable)
    if not r.reachable:
        a.findings.append(Finding("low", "reachability", f"not reachable: {r.error}"))
        return a
    a.details = {"banner": r.banner, "kex": r.kex, "pq_kex": r.pq_kex, "host_keys": r.host_keys}
    if r.pq_kex:
        a.findings.append(Finding("ok", "key-exchange", f"PQ hybrid KEX offered: {', '.join(r.pq_kex)}"))
    else:
        a.findings.append(Finding("high", "key-exchange", "No PQ KEX (mlkem768x25519 / sntrup761x25519); upgrade to OpenSSH 9.9+"))
    if "ssh-dss" in r.host_keys:
        a.findings.append(Finding("critical", "host-key", "DSA host key offered"))
    if any(h.startswith(QUANTUM_VULNERABLE_HOSTKEYS) for h in r.host_keys):
        a.findings.append(Finding("medium", "host-key", "Host keys are classical (RSA/ECDSA/Ed25519); quantum-vulnerable signatures"))
    return a


def parse_target(t: str) -> tuple[str, str, int]:
    """'ssh://host:2222', 'host:443', 'host' -> (service, host, port)."""
    service = "tls"
    if "://" in t:
        service, t = t.split("://", 1)
        service = "ssh" if service == "ssh" else "tls"
    host, _, port = t.partition(":")
    return service, host, int(port) if port else (22 if service == "ssh" else 443)


def scan_one(target: str, timeout: float = 5.0) -> Asset:
    service, host, port = parse_target(target)
    if service == "ssh":
        return assess_ssh(scan_ssh(host, port, timeout))
    return assess_tls(scan_tls(host, port, timeout))


def scan(targets: list[str], timeout: float = 5.0, workers: int = 16) -> list[Asset]:
    """Scan targets concurrently; results keep the input order."""
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as pool:
        return list(pool.map(lambda t: scan_one(t, timeout), targets))


def to_json(assets: list[Asset]) -> str:
    return json.dumps([{**asdict(a), "risk": a.risk} for a in assets], indent=2)


def to_csv(assets: list[Asset]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "service", "risk", "pq_key_exchange", "signature_or_hostkey", "tls_version"])
    for a in assets:
        d = a.details
        pq = ";".join(d.get("pq_groups") or d.get("pq_kex") or [])
        sig = (d.get("certificate") or {}).get("signature_algorithm") if a.service == "tls" else ";".join(d.get("host_keys", [])[:3])
        w.writerow([a.target, a.service, a.risk, pq or "none", sig or "", d.get("tls_version", "")])
    return buf.getvalue()


def to_markdown(assets: list[Asset]) -> str:
    ready = sum(1 for a in assets if a.reachable and a.risk in ("ok", "medium", "low") and
                (a.details.get("pq_groups") or a.details.get("pq_kex")))
    lines = ["# PQC readiness report", "",
             f"**{ready}/{len(assets)}** endpoints offer post-quantum key exchange.", "",
             "| Target | Service | Risk | PQ key exchange | Signature / host key |", "|---|---|---|---|---|"]
    for a in sorted(assets, key=lambda a: RISK_ORDER[a.risk]):
        d = a.details
        pq = ", ".join(d.get("pq_groups") or d.get("pq_kex") or []) or "❌ none"
        sig = ((d.get("certificate") or {}).get("signature_algorithm", "") if a.service == "tls"
               else ", ".join(d.get("host_keys", [])[:3]))
        lines.append(f"| {a.target} | {a.service} | **{a.risk}** | {pq} | {sig} |")
    lines += ["", "## Findings", ""]
    for a in assets:
        for f in sorted(a.findings, key=lambda f: RISK_ORDER[f.risk]):
            lines.append(f"- `{a.target}` **{f.risk}** [{f.area}] {f.message}")
    return "\n".join(lines) + "\n"
