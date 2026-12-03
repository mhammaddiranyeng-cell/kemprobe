"""OPC UA endpoint discovery probe (OPC 10000-6 binary protocol).

Every OPC UA server answers GetEndpoints on an unauthenticated SecurityPolicy#None
channel, because clients need the list to pick a secure endpoint. The reply lists
each endpoint's security mode and policy (all published policies are RSA- or
ECC-based), the server's application-instance certificate, and the user-token types.
kemprobe opens that discovery channel, asks once, and disconnects: no session,
no login and no reads of the address space.
"""
from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass, field

POLICY_PREFIX = "http://opcfoundation.org/UA/SecurityPolicy#"
NONE_POLICY = POLICY_PREFIX + "None"
SECURITY_MODES = {1: "None", 2: "Sign", 3: "SignAndEncrypt"}
TOKEN_TYPES = {0: "Anonymous", 1: "UserName", 2: "Certificate", 3: "IssuedToken"}

# Policy -> (risk, why). All of these are classical public-key crypto.
POLICIES = {
    "None": ("high", "no signing or encryption"),
    "Basic128Rsa15": ("critical", "deprecated: RSA PKCS#1 v1.5 + SHA-1"),
    "Basic256": ("critical", "deprecated: SHA-1 signatures"),
    "Basic256Sha256": ("high", "RSA key transport + RSA signatures (quantum-vulnerable)"),
    "Aes128_Sha256_RsaOaep": ("high", "RSA-OAEP key transport (quantum-vulnerable)"),
    "Aes256_Sha256_RsaPss": ("high", "RSA-OAEP / RSA-PSS (quantum-vulnerable)"),
    "ECC_nistP256": ("high", "ECDH / ECDSA P-256 (quantum-vulnerable)"),
    "ECC_nistP384": ("high", "ECDH / ECDSA P-384 (quantum-vulnerable)"),
    "ECC_brainpoolP256r1": ("high", "ECDH / ECDSA brainpool (quantum-vulnerable)"),
    "ECC_brainpoolP384r1": ("high", "ECDH / ECDSA brainpool (quantum-vulnerable)"),
    "ECC_curve25519": ("high", "X25519 / Ed25519 (quantum-vulnerable)"),
    "ECC_curve448": ("high", "X448 / Ed448 (quantum-vulnerable)"),
}



def policy_risk(policy: str) -> tuple[str, str]:
    """Risk for a policy name, including the OPC UA 1.05 ECC_* / RSA_DH_* families."""
    if policy in POLICIES:
        return POLICIES[policy]
    if policy.startswith("ECC_"):
        return "high", "elliptic-curve key agreement + signatures (quantum-vulnerable)"
    if policy.startswith("RSA_DH_"):
        return "high", "RSA signatures + finite-field Diffie-Hellman (quantum-vulnerable)"
    return "medium", "unknown policy; review manually"


# Binary encoding ids of the services we use (OPC 10000-6 NodeIds, namespace 0)
OPEN_REQ, OPEN_RESP = 446, 449
GET_ENDPOINTS_REQ, GET_ENDPOINTS_RESP = 428, 431
CLOSE_REQ = 452


# ---------- encoding ----------
def _string(v: str | None) -> bytes:
    if v is None:
        return struct.pack("<i", -1)
    b = v.encode()
    return struct.pack("<i", len(b)) + b


def _nodeid(n: int) -> bytes:
    return b"\x01\x00" + struct.pack("<H", n)  # FourByte encoding, namespace 0


def _request_header(handle: int) -> bytes:
    ts = int((time.time() + 11644473600) * 10_000_000)  # 100 ns ticks since 1601
    return (b"\x00\x00"                       # AuthenticationToken: null NodeId
            + struct.pack("<qII", ts, handle, 0)
            + _string(None)                    # AuditEntryId
            + struct.pack("<I", 10_000)        # TimeoutHint (ms)
            + b"\x00\x00\x00")                 # AdditionalHeader: null ExtensionObject


def _frame(kind: bytes, body: bytes) -> bytes:
    return kind + b"F" + struct.pack("<I", len(body) + 8) + body


def hello(endpoint_url: str) -> bytes:
    return _frame(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + _string(endpoint_url))


def open_secure_channel() -> bytes:
    body = (struct.pack("<I", 0)                                   # SecureChannelId
            + _string(NONE_POLICY) + _string(None) + _string(None)  # asymmetric security header
            + struct.pack("<II", 1, 1)                              # sequence number, request id
            + _nodeid(OPEN_REQ) + _request_header(1)
            + struct.pack("<IiI", 0, 0, 1)                          # protocol version, Issue, mode None
            + struct.pack("<i", 0)                                  # ClientNonce: empty ByteString
            + struct.pack("<I", 600_000))                           # RequestedLifetime
    return _frame(b"OPN", body)


def get_endpoints(channel_id: int, token_id: int, endpoint_url: str) -> bytes:
    body = (struct.pack("<IIII", channel_id, token_id, 2, 2)
            + _nodeid(GET_ENDPOINTS_REQ) + _request_header(2)
            + _string(endpoint_url) + struct.pack("<ii", -1, -1))  # LocaleIds, ProfileUris
    return _frame(b"MSG", body)


def close_secure_channel(channel_id: int, token_id: int) -> bytes:
    body = struct.pack("<IIII", channel_id, token_id, 3, 3) + _nodeid(CLOSE_REQ) + _request_header(3)
    return _frame(b"CLO", body)


# ---------- decoding ----------
class Reader:
    def __init__(self, data: bytes, pos: int = 0):
        self.d, self.p = data, pos

    def take(self, n: int) -> bytes:
        if self.p + n > len(self.d):
            raise ValueError("truncated OPC UA message")
        b = self.d[self.p:self.p + n]
        self.p += n
        return b

    def u8(self) -> int: return self.take(1)[0]
    def u16(self) -> int: return struct.unpack("<H", self.take(2))[0]
    def u32(self) -> int: return struct.unpack("<I", self.take(4))[0]
    def i32(self) -> int: return struct.unpack("<i", self.take(4))[0]
    def i64(self) -> int: return struct.unpack("<q", self.take(8))[0]

    def bytestring(self) -> bytes | None:
        n = self.i32()
        return None if n < 0 else self.take(n)

    def string(self) -> str | None:
        b = self.bytestring()
        return None if b is None else b.decode(errors="replace")

    def strings(self) -> list[str]:
        n = self.i32()
        return [self.string() or "" for _ in range(max(n, 0))]

    def nodeid(self) -> int | str:
        enc = self.u8()
        if enc == 0x00:
            return self.u8()
        if enc == 0x01:
            self.u8()
            return self.u16()
        if enc == 0x02:
            self.u16()
            return self.u32()
        if enc == 0x03:
            self.u16()
            return self.string() or ""
        if enc in (0x04, 0x05):  # Guid / ByteString identifiers
            self.u16()
            return self.take(16).hex() if enc == 0x04 else (self.bytestring() or b"").hex()
        raise ValueError(f"unsupported NodeId encoding {enc:#x}")

    def localized_text(self) -> str | None:
        mask = self.u8()
        if mask & 1:
            self.string()
        return self.string() if mask & 2 else None

    def extension_object(self) -> None:
        self.nodeid()
        if self.u8() & 1:
            self.bytestring()

    def diagnostic_info(self) -> None:
        mask = self.u8()
        for bit in (1, 2, 4, 8):
            if mask & bit:
                self.i32()
        if mask & 0x10:
            self.string()
        if mask & 0x20:
            self.u32()
        if mask & 0x40:
            self.diagnostic_info()

    def response_header(self) -> int:
        self.i64()
        self.u32()
        status = self.u32()
        self.diagnostic_info()
        self.strings()
        self.extension_object()
        return status


@dataclass
class Endpoint:
    url: str
    security_mode: str
    security_policy: str
    user_tokens: list[str]
    security_level: int
    certificate: bytes | None = field(default=None, repr=False)


def parse_get_endpoints_response(msg: bytes) -> list[Endpoint]:
    """Parse a complete MSG frame carrying GetEndpointsResponse."""
    r = Reader(msg, 8)
    r.u32(); r.u32(); r.u32(); r.u32()  # channel id, token id, sequence number, request id
    if r.nodeid() != GET_ENDPOINTS_RESP:
        raise ValueError("not a GetEndpointsResponse")
    status = r.response_header()
    if status & 0x80000000:
        raise ValueError(f"GetEndpoints failed: StatusCode {status:#010x}")
    out = []
    for _ in range(max(r.i32(), 0)):
        url = r.string() or ""
        r.string(); r.string(); r.localized_text(); r.i32(); r.string(); r.string(); r.strings()  # ApplicationDescription
        cert = r.bytestring()
        mode = SECURITY_MODES.get(r.i32(), "Invalid")
        policy = (r.string() or "").removeprefix(POLICY_PREFIX)
        tokens = []
        for _ in range(max(r.i32(), 0)):
            r.string()
            tokens.append(TOKEN_TYPES.get(r.i32(), "Unknown"))
            r.string(); r.string(); r.string()
        r.string()  # TransportProfileUri
        out.append(Endpoint(url, mode, policy, tokens, r.u8(), cert))
    return out


def _recv_frame(s: socket.socket) -> bytes:
    hdr = b""
    while len(hdr) < 8:
        c = s.recv(8 - len(hdr))
        if not c:
            raise ConnectionError("connection closed")
        hdr += c
    size = struct.unpack("<I", hdr[4:8])[0]
    if size < 8 or size > 16 * 1024 * 1024:
        raise ValueError("bad OPC UA frame size")
    body = b""
    while len(body) < size - 8:
        c = s.recv(size - 8 - len(body))
        if not c:
            raise ConnectionError("connection closed")
        body += c
    frame = hdr + body
    if frame[:3] == b"ERR":
        r = Reader(frame, 8)
        code = r.u32()
        raise ConnectionError(f"server error {code:#010x}: {r.string()}")
    return frame


def _recv_message(s: socket.socket) -> bytes:
    """Reassemble chunked MSG frames ('C' = more chunks follow, 'F' = final)."""
    frame = _recv_frame(s)
    if frame[3:4] != b"C":
        return frame
    head, parts = frame[:24], [frame[24:]]
    while True:
        frame = _recv_frame(s)
        parts.append(frame[24:])
        if frame[3:4] == b"F":
            body = b"".join(parts)
            return head[:3] + b"F" + struct.pack("<I", 24 + len(body)) + head[8:24] + body


@dataclass
class OpcUaResult:
    host: str
    port: int
    reachable: bool = True
    endpoints: list[Endpoint] = field(default_factory=list)
    error: str | None = None


def scan_opcua(host: str, port: int = 4840, timeout: float = 5.0, path: str = "") -> OpcUaResult:
    """`path` is the endpoint path some servers require, e.g. '/milo' or '/freeopcua/server/'."""
    res = OpcUaResult(host, port)
    url = f"opc.tcp://{host}:{port}{'/' + path.lstrip('/') if path else ''}"
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(hello(url))
            if _recv_frame(s)[:3] != b"ACK":
                raise ConnectionError("no ACK to Hello")
            s.sendall(open_secure_channel())
            opn = Reader(_recv_frame(s), 8)
            channel_id = opn.u32()
            opn.string(); opn.bytestring(); opn.bytestring()  # asymmetric header
            opn.u32(); opn.u32()
            if opn.nodeid() != OPEN_RESP:
                raise ConnectionError("unexpected reply to OpenSecureChannel")
            status = opn.response_header()
            if status & 0x80000000:
                raise ConnectionError(f"OpenSecureChannel failed: {status:#010x}")
            opn.u32()                     # server protocol version
            opn.u32()                     # SecurityToken.ChannelId
            token_id = opn.u32()
            s.sendall(get_endpoints(channel_id, token_id, url))
            res.endpoints = parse_get_endpoints_response(_recv_message(s))
            s.sendall(close_secure_channel(channel_id, token_id))
    except (OSError, ValueError, ConnectionError) as e:
        res.reachable, res.error = False, str(e)
    return res
