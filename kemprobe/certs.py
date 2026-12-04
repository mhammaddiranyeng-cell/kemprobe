"""Certificate inventory: signature + public-key algorithms and quantum risk."""
from __future__ import annotations

from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

PQ_SIG_OIDS = {  # ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{i}": "SLH-DSA" for i in range(20, 32)},
}


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_after: str
    signature_algorithm: str
    key_type: str
    key_bits: int | None
    quantum_safe: bool
    not_before: str | None = None
    sha256: str | None = None
    signature_oid: str | None = None
    key_oid: str | None = None


def split_der_chain(blob: bytes) -> list[bytes]:
    """Split concatenated DER certificates (OPC UA may send leaf + issuers in one ByteString)."""
    out, p = [], 0
    while p + 2 <= len(blob) and blob[p] == 0x30:
        n = blob[p + 1]
        if n < 0x80:
            hdr, length = 2, n
        else:
            k = n & 0x7F
            hdr, length = 2 + k, int.from_bytes(blob[p + 2:p + 2 + k], "big")
        out.append(blob[p:p + hdr + length])
        p += hdr + length
    return out or [blob]


KEY_OIDS = {"RSA": "1.2.840.113549.1.1.1", "ECDSA": "1.2.840.10045.2.1", "Ed25519": "1.3.101.112",
            "Ed448": "1.3.101.113", "DSA": "1.2.840.10040.4.1"}


def _key_oid(c: x509.Certificate, key_type: str | None = None) -> str | None:
    """SubjectPublicKeyInfo algorithm OID. Certificate.public_key_algorithm_oid needs cryptography 43+."""
    oid = getattr(c, "public_key_algorithm_oid", None)
    if oid is not None:
        return oid.dotted_string
    return KEY_OIDS.get((key_type or "").split("-")[0])


def inspect_cert(der: bytes) -> CertInfo:
    c = x509.load_der_x509_certificate(der)
    sig_oid = c.signature_algorithm_oid.dotted_string
    sig_name = PQ_SIG_OIDS.get(sig_oid) or getattr(c.signature_algorithm_oid, "_name", sig_oid)
    try:
        k = c.public_key()
        if isinstance(k, rsa.RSAPublicKey):
            kt, bits = "RSA", k.key_size
        elif isinstance(k, ec.EllipticCurvePublicKey):
            kt, bits = f"ECDSA-{k.curve.name}", k.curve.key_size
        elif isinstance(k, ed25519.Ed25519PublicKey):
            kt, bits = "Ed25519", 256
        elif isinstance(k, ed448.Ed448PublicKey):
            kt, bits = "Ed448", 448
        elif isinstance(k, dsa.DSAPublicKey):
            kt, bits = "DSA", k.key_size
        else:
            kt, bits = type(k).__name__, None
    except Exception:  # unknown (e.g. ML-DSA) keys
        kt, bits = PQ_SIG_OIDS.get(_key_oid(c) or "", "unknown"), None
    return CertInfo(
        subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string(),
        not_after=c.not_valid_after_utc.isoformat(), signature_algorithm=sig_name,
        key_type=kt, key_bits=bits, quantum_safe=sig_oid in PQ_SIG_OIDS,
        not_before=c.not_valid_before_utc.isoformat(), sha256=c.fingerprint(hashes.SHA256()).hex(),
        signature_oid=sig_oid, key_oid=_key_oid(c, kt),
    )
