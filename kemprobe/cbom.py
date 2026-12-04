"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) export.

Each scanned endpoint becomes a `protocol` crypto asset (TLS, SSH or OPC UA SecureChannel).
It depends on the `algorithm` assets it negotiates or offers, and on the `certificate`
assets it presents. Certificates reference their signature algorithm and a `public-key`
asset. kemprobe's risk verdicts travel as `kemprobe:*` properties, so the file can be
merged into an existing SBOM/CBOM pipeline (Dependency-Track, IBM CBOMkit, ...).
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from . import __version__
from .inventory import Asset

# name -> (primitive, nistQuantumSecurityLevel, classicalSecurityLevel, parameterSet, oid)
ALGORITHMS: dict[str, tuple[str, int, int | None, str | None, str | None]] = {
    # TLS groups
    "X25519MLKEM768": ("kem", 3, 128, "768", None),
    "SecP256r1MLKEM768": ("kem", 3, 128, "768", None),
    "SecP384r1MLKEM1024": ("kem", 5, 192, "1024", None),
    "MLKEM768": ("kem", 3, None, "768", "2.16.840.1.101.3.4.4.2"),
    "MLKEM1024": ("kem", 5, None, "1024", "2.16.840.1.101.3.4.4.3"),
    "X25519Kyber768Draft00": ("kem", 3, 128, "768", None),
    "x25519": ("key-agree", 0, 128, None, "1.3.101.110"),
    "secp256r1": ("key-agree", 0, 128, None, "1.2.840.10045.3.1.7"),
    "secp384r1": ("key-agree", 0, 192, None, "1.3.132.0.34"),
    # SSH key exchange
    "mlkem768x25519-sha256": ("kem", 3, 128, "768", None),
    "mlkem768nistp256-sha256": ("kem", 3, 128, "768", None),
    "mlkem1024nistp384-sha384": ("kem", 5, 192, "1024", None),
}
PQ_SIG = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5, "SLH-DSA": 1}


def _classify(name: str) -> tuple[str, int | None]:
    """(primitive, nistQuantumSecurityLevel) for names not in ALGORITHMS."""
    if name in PQ_SIG:
        return "signature", PQ_SIG[name]
    n = name.lower()
    if "sntrup761" in n:
        return "kem", None  # post-quantum, but not a NIST-categorised scheme
    if any(k in n for k in ("diffie-hellman", "curve25519", "curve448", "ecdh", "x25519", "x448")):
        return "key-agree", 0
    if any(k in n for k in ("rsa", "ecdsa", "ed25519", "ed448", "dss", "dsa")):
        return "signature", 0
    return "other", None


def _ref(kind: str, name: str) -> str:
    return f"{kind}:{re.sub(r'[^A-Za-z0-9._@:-]+', '-', name)}"


class _Bom:
    def __init__(self):
        self.components: dict[str, dict] = {}
        self.deps: dict[str, set[str]] = {}

    def add(self, comp: dict) -> str:
        self.components.setdefault(comp["bom-ref"], comp)
        return comp["bom-ref"]

    def depends(self, ref: str, on: str) -> None:
        self.deps.setdefault(ref, set()).add(on)

    def algorithm(self, name: str, crypto_functions: list[str] | None = None) -> str:
        if name in ALGORITHMS:
            prim, nql, csl, pset, oid = ALGORITHMS[name]
        else:
            (prim, nql), csl, pset, oid = _classify(name), None, None, None
        props: dict = {"primitive": prim, "executionEnvironment": "unknown", "implementationPlatform": "unknown"}
        if pset:
            props["parameterSetIdentifier"] = pset
        if csl:
            props["classicalSecurityLevel"] = csl
        if nql is not None:
            props["nistQuantumSecurityLevel"] = nql
        if crypto_functions:
            props["cryptoFunctions"] = crypto_functions
        crypto: dict = {"assetType": "algorithm", "algorithmProperties": props}
        if oid:
            crypto["oid"] = oid
        return self.add({
            "type": "cryptographic-asset", "bom-ref": _ref("algorithm", name), "name": name,
            "cryptoProperties": crypto,
            "properties": [{"name": "kemprobe:quantum-safe", "value": str(bool(nql)).lower()}],
        })

    def certificate(self, c: dict) -> str:
        sig = self.algorithm(c["signature_algorithm"], ["sign", "verify"])
        key = self.add({
            "type": "cryptographic-asset", "bom-ref": _ref("key", f"{c['key_type']}-{c['key_bits'] or 'unknown'}-{c['sha256'][:16]}"),
            "name": f"{c['key_type']} public key",
            "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                "type": "public-key", **({"size": c["key_bits"]} if c.get("key_bits") else {}),
                "algorithmRef": self.algorithm(c["key_type"]),
            }, **({"oid": c["key_oid"]} if c.get("key_oid") else {})},
        })
        props = {"subjectName": c["subject"], "issuerName": c["issuer"], "notValidAfter": c["not_after"],
                 "signatureAlgorithmRef": sig, "subjectPublicKeyRef": key, "certificateFormat": "X.509"}
        if c.get("not_before"):
            props["notValidBefore"] = c["not_before"]
        return self.add({
            "type": "cryptographic-asset", "bom-ref": _ref("certificate", c["sha256"]), "name": c["subject"] or c["sha256"],
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
            "hashes": [{"alg": "SHA-256", "content": c["sha256"]}],
            "properties": [{"name": "kemprobe:quantum-safe", "value": str(c["quantum_safe"]).lower()}],
        })


def to_cyclonedx(assets: list[Asset]) -> dict:
    bom = _Bom()
    for a in assets:
        if not a.reachable or a.service == "unknown":
            continue
        d = a.details
        if a.service == "ssh":
            ptype, version, suites = "ssh", "2.0", []
            algs = [bom.algorithm(k, ["keygen", "encapsulate", "decapsulate"] if k in ALGORITHMS else None)
                    for k in d.get("kex", [])]
            algs += [bom.algorithm(h, ["sign", "verify"]) for h in d.get("host_keys", [])]
            certs = []
        elif a.service == "opcua":
            ptype, version = "other", None
            suites = [{"name": p} for p in d.get("policies", [])]
            algs = []
            certs = [bom.certificate(c) for c in d.get("chain", [])]
        else:
            ptype, version, suites = "tls", (d.get("tls_version") or "").replace("TLSv", "") or None, []
            algs = [bom.algorithm(g, ["keygen", "encapsulate", "decapsulate"] if ALGORITHMS.get(g, ("",))[0] == "kem" else None)
                    for g in d.get("groups", [])]
            certs = [bom.certificate(c) for c in d.get("chain", [])]
        pprops: dict = {"type": ptype, "cryptoRefArray": algs + certs}
        if version:
            pprops["version"] = version
        if suites:
            pprops["cipherSuites"] = suites
        ref = bom.add({
            "type": "cryptographic-asset", "bom-ref": _ref("protocol", f"{a.service}@{a.target}"),
            "name": f"{'OPC UA SecureChannel' if a.service == 'opcua' else a.service.upper()} @ {a.target}",
            "cryptoProperties": {"assetType": "protocol", "protocolProperties": pprops},
            "properties": [
                {"name": "kemprobe:service", "value": a.service},
                {"name": "kemprobe:risk", "value": a.risk},
                {"name": "kemprobe:pq-key-exchange", "value": ", ".join(d.get("pq_groups") or d.get("pq_kex") or []) or "none"},
                *({"name": f"kemprobe:finding:{f.risk}", "value": f"[{f.area}] {f.message}"} for f in a.findings),
            ],
        })
        for r in algs + certs:
            bom.depends(ref, r)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "tools": {"components": [{"type": "application", "name": "kemprobe", "version": __version__,
                                       "externalReferences": [{"type": "vcs", "url": "https://github.com/mhammaddiranyeng-cell/kemprobe"}]}]},
        },
        "components": list(bom.components.values()),
        "dependencies": [{"ref": r, "dependsOn": sorted(on)} for r, on in bom.deps.items()],
    }


def to_cbom_json(assets: list[Asset]) -> str:
    return json.dumps(to_cyclonedx(assets), indent=2)
