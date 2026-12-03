"""Turn raw probe results into a crypto inventory with risk findings."""
from __future__ import annotations

import csv
import io
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field

from .certs import CertInfo, inspect_cert, split_der_chain
from .opcua import OpcUaResult, policy_risk, scan_opcua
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


def assess_tls(r: TlsResult, service: str = "tls") -> Asset:
    a = Asset(f"{r.host}:{r.port}", service, r.reachable)
    if r.starttls and r.starttls_offered is False:
        a.reachable = True
        a.details = {"starttls": False}
        a.findings.append(Finding("high", "protocol", f"{service.upper()} without STARTTLS: traffic is sent in cleartext"))
        return a
    if not r.reachable:
        a.findings.append(Finding("low", "reachability", f"not reachable: {r.error}"))
        return a
    cert: CertInfo | None = inspect_cert(r.cert_der) if r.cert_der else None
    chain = [inspect_cert(d) for d in r.chain_der] or ([cert] if cert else [])
    if r.error:
        a.findings.append(Finding("low", "reachability", f"{r.error} (group probes still ran)"))
    a.details = {"tls_version": r.tls_version, "groups": r.groups, "pq_groups": r.pq_groups,
                 "certificate": asdict(cert) if cert else None, "chain": [asdict(c) for c in chain]}
    if r.pq_groups:
        a.findings.append(Finding("ok", "key-exchange", f"PQ hybrid key exchange supported: {', '.join(r.pq_groups)}"))
    else:
        a.findings.append(Finding("high", "key-exchange",
                                  "No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later"))
    if r.tls_version and r.tls_version != "TLSv1.3":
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


def assess_opcua(r: OpcUaResult) -> Asset:
    a = Asset(f"{r.host}:{r.port}", "opcua", r.reachable)
    if not r.reachable:
        a.findings.append(Finding("low", "reachability", f"not reachable: {r.error}"))
        return a
    eps = r.endpoints
    policies = sorted({e.security_policy for e in eps})
    cert_blob = next((e.certificate for e in eps if e.certificate), None)
    chain = [inspect_cert(d) for d in split_der_chain(cert_blob)] if cert_blob else []
    cert = chain[0] if chain else None
    a.details = {
        "endpoints": [{"url": e.url, "mode": e.security_mode, "policy": e.security_policy,
                       "user_tokens": e.user_tokens, "security_level": e.security_level} for e in eps],
        "policies": policies, "certificate": asdict(cert) if cert else None,
        "chain": [asdict(c) for c in chain], "pq_groups": [],
    }
    for pol in policies:
        risk, why = policy_risk(pol)
        if pol == "None":
            a.findings.append(Finding(risk, "opcua-policy", "Endpoint with SecurityPolicy None: messages are neither signed nor encrypted"))
        elif risk == "critical":
            a.findings.append(Finding(risk, "opcua-policy", f"{pol} offered ({why}); disable it"))
    secure = [p for p in policies if p != "None"]
    if secure:
        a.findings.append(Finding("high", "key-exchange",
                                  f"OPC UA channel keys are protected only by classical crypto ({', '.join(secure)}): "
                                  "recorded plant traffic is exposed to harvest-now-decrypt-later"))
    if any("Anonymous" in e.user_tokens for e in eps if e.security_mode != "None"):
        a.findings.append(Finding("medium", "opcua-auth", "Anonymous user tokens accepted on a secured endpoint"))
    if cert:
        if cert.key_type == "RSA" and (cert.key_bits or 0) < 2048:
            a.findings.append(Finding("critical", "certificate", f"Application certificate uses RSA-{cert.key_bits}"))
        if "sha1" in cert.signature_algorithm.lower():
            a.findings.append(Finding("high", "certificate", f"Application certificate signed with {cert.signature_algorithm}"))
        if not cert.quantum_safe:
            a.findings.append(Finding("medium", "certificate",
                                      f"Application certificate {cert.key_type}-{cert.key_bits} is quantum-vulnerable"))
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


# scheme -> (service label, default port, STARTTLS protocol)
SCHEMES = {
    "tls": ("tls", 443, None), "https": ("tls", 443, None),
    "ssh": ("ssh", 22, None),
    "smtp": ("smtp", 25, "smtp"), "submission": ("smtp", 587, "smtp"), "smtps": ("smtp", 465, None),
    "mqtts": ("mqtts", 8883, None), "mqtt+tls": ("mqtts", 8883, None),
    "modbus-tls": ("modbus-tls", 802, None), "mbaps": ("modbus-tls", 802, None),
    "opc.tcp": ("opcua", 4840, None), "opcua": ("opcua", 4840, None),
}


def parse_target(t: str) -> tuple[str, str, int]:
    """'ssh://host:2222', 'opc.tcp://plc:4840/path', 'host:443', 'host' -> (scheme, host, port)."""
    scheme = "tls"
    if "://" in t:
        scheme, t = t.split("://", 1)
        scheme = scheme.lower()
        if scheme not in SCHEMES:
            raise ValueError(f"unknown scheme {scheme!r}; use one of {', '.join(sorted(SCHEMES))}")
    t = t.split("/", 1)[0]
    host, _, port = t.rpartition(":") if t.count(":") == 1 else (t, "", "")
    return scheme, host, int(port) if port else SCHEMES[scheme][1]


def scan_one(target: str, timeout: float = 5.0) -> Asset:
    """Never raises: a malformed reply from one target becomes a finding, not a crashed run."""
    try:
        return _scan_one(target, timeout)
    except Exception as e:  # noqa: BLE001
        a = Asset(target, "unknown", False)
        a.findings.append(Finding("low", "error", f"scan failed: {type(e).__name__}: {e}"))
        return a


def _scan_one(target: str, timeout: float = 5.0) -> Asset:
    scheme, host, port = parse_target(target)
    service, _, starttls = SCHEMES[scheme]
    if service == "ssh":
        return assess_ssh(scan_ssh(host, port, timeout))
    if service == "opcua":
        path = target.split("://", 1)[-1].partition("/")[2]
        return assess_opcua(scan_opcua(host, port, timeout, path))
    return assess_tls(scan_tls(host, port, timeout, starttls=starttls), service)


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
        sig = ";".join(d.get("host_keys", [])[:3]) if a.service == "ssh" else (d.get("certificate") or {}).get("signature_algorithm")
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
        if not a.reachable:
            pq = "—"
        elif a.service == "opcua":
            pols = d.get("policies", [])
            secure = [p for p in pols if p != "None"]
            pq += f" ({len(secure)} classical polic{'y' if len(secure) == 1 else 'ies'}{' + None' if 'None' in pols else ''})"
        sig = (", ".join(d.get("host_keys", [])[:3]) if a.service == "ssh"
               else (d.get("certificate") or {}).get("signature_algorithm", ""))
        lines.append(f"| {a.target} | {a.service} | **{a.risk}** | {pq} | {sig} |")
    lines += ["", "## Findings", ""]
    for a in assets:
        for f in sorted(a.findings, key=lambda f: RISK_ORDER[f.risk]):
            lines.append(f"- `{a.target}` **{f.risk}** [{f.area}] {f.message}")
    return "\n".join(lines) + "\n"
