"""Raw TLS 1.3 probing for post-quantum (ML-KEM) key-exchange groups.

Python's ssl module cannot offer ML-KEM groups on most installs, so we build
the ClientHello by hand. We list ONLY the group under test in
supported_groups and send an EMPTY key_share. A TLS 1.3 server that supports
the group must answer with a HelloRetryRequest selecting it; otherwise it
sends a handshake_failure alert. No key material is ever generated, so the
probe is cheap and passive-safe.
"""
from __future__ import annotations

import os
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
}
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x6399}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601]


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def build_client_hello(host: str, groups: list[int]) -> bytes:
    sni = host.encode()
    exts = b"".join([
        _ext(0x0000, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni),
        _ext(0x002B, b"\x02\x03\x04"),  # supported_versions: TLS 1.3 only
        _ext(0x000A, struct.pack("!H", 2 * len(groups)) + b"".join(struct.pack("!H", g) for g in groups)),
        _ext(0x000D, struct.pack("!H", 2 * len(SIG_ALGS)) + b"".join(struct.pack("!H", s) for s in SIG_ALGS)),
        _ext(0x0033, b"\x00\x00"),  # key_share: empty -> forces HRR
        _ext(0x002D, b"\x01\x01"),  # psk_key_exchange_modes
    ])
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_client_hello_groups(record: bytes) -> list[int]:
    """Return supported_groups from a ClientHello record (used by tests / fake servers)."""
    p = 5 + 4 + 2 + 32
    p += 1 + record[p]
    p += 2 + struct.unpack("!H", record[p:p + 2])[0]
    p += 1 + record[p]
    end = p + 2 + struct.unpack("!H", record[p:p + 2])[0]
    p += 2
    while p < end:
        t, n = struct.unpack("!HH", record[p:p + 4])
        if t == 0x000A:
            d = record[p + 6:p + 4 + n]
            return [struct.unpack("!H", d[i:i + 2])[0] for i in range(0, len(d), 2)]
        p += 4 + n
    return []


@dataclass
class ServerReply:
    kind: str  # "hrr" | "server_hello" | "alert" | "other"
    group: int | None = None
    alert: int | None = None


def parse_server_reply(data: bytes) -> ServerReply:
    if len(data) < 7:
        return ServerReply("other")
    if data[0] == 0x15:
        return ServerReply("alert", alert=data[6])
    if data[0] != 0x16 or data[5] != 0x02:
        return ServerReply("other")
    p = 9
    random = data[p + 2:p + 34]
    p += 34
    p += 1 + data[p]          # session id
    p += 3                    # cipher suite + compression
    end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
    p += 2
    group = None
    while p + 4 <= min(end, len(data)):
        t, n = struct.unpack("!HH", data[p:p + 4])
        if t == 0x0033 and n >= 2:
            group = struct.unpack("!H", data[p + 4:p + 6])[0]
        p += 4 + n
    return ServerReply("hrr" if random == HRR_RANDOM else "server_hello", group=group)


def _recv_record(sock: socket.socket) -> bytes:
    hdr = b""
    while len(hdr) < 5:
        chunk = sock.recv(5 - len(hdr))
        if not chunk:
            return hdr
        hdr += chunk
    need = struct.unpack("!H", hdr[3:5])[0]
    body = b""
    while len(body) < need:
        chunk = sock.recv(need - len(body))
        if not chunk:
            break
        body += chunk
    return hdr + body


class NoStartTLS(Exception):
    """The server speaks the protocol but does not offer STARTTLS."""


def _readline(sock: socket.socket, limit: int = 4096) -> bytes:
    line = b""
    while not line.endswith(b"\n") and len(line) < limit:
        c = sock.recv(1)
        if not c:
            raise ConnectionError("connection closed during STARTTLS")
        line += c
    return line


def _smtp_reply(sock: socket.socket) -> tuple[int, list[str]]:
    """Read a (possibly multi-line) SMTP reply: '250-A', '250-B', '250 C'."""
    lines = []
    while True:
        line = _readline(sock).decode(errors="replace").rstrip("\r\n")
        lines.append(line[4:])
        if len(line) < 4 or line[3] != "-":
            return int(line[:3]), lines


def smtp_starttls(sock: socket.socket) -> None:
    code, _ = _smtp_reply(sock)
    if code != 220:
        raise ConnectionError(f"SMTP greeting {code}")
    sock.sendall(b"EHLO kemprobe.invalid\r\n")
    code, ext = _smtp_reply(sock)
    if code != 250:
        raise ConnectionError(f"EHLO rejected ({code})")  # a refusal, not proof that STARTTLS is missing
    if not any(e.upper().startswith("STARTTLS") for e in ext):
        raise NoStartTLS("server does not advertise STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    code, _ = _smtp_reply(sock)
    if code != 220:
        raise NoStartTLS(f"STARTTLS refused ({code})")


STARTTLS = {"smtp": smtp_starttls}


def open_tls_socket(host: str, port: int, timeout: float, starttls: str | None = None) -> socket.socket:
    """TCP connect and, if needed, run the plaintext upgrade so the next byte sent is a ClientHello."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        if starttls:
            STARTTLS[starttls](s)
    except BaseException:
        s.close()
        raise
    return s


def probe_group(host: str, port: int, group: int, timeout: float = 5.0, sni: str | None = None,
                starttls: str | None = None) -> bool:
    """True if the server selects `group` for TLS 1.3 key exchange."""
    try:
        with open_tls_socket(host, port, timeout, starttls) as s:
            s.sendall(build_client_hello(sni or host, [group]))
            reply = parse_server_reply(_recv_record(s))
    except (OSError, ConnectionError, NoStartTLS):
        return False
    return reply.kind in ("hrr", "server_hello") and reply.group == group


@dataclass
class TlsResult:
    host: str
    port: int
    reachable: bool = True
    tls_version: str | None = None
    groups: list[str] = field(default_factory=list)
    pq_groups: list[str] = field(default_factory=list)
    cert_der: bytes | None = field(default=None, repr=False)
    chain_der: list[bytes] = field(default_factory=list, repr=False)
    starttls: str | None = None
    starttls_offered: bool | None = None
    error: str | None = None


def peer_chain(s: ssl.SSLSocket) -> list[bytes]:
    """DER certificates exactly as the server sent them (leaf first).

    Public API on Python 3.13+, private _sslobj method on 3.10-3.12.
    """
    getter = getattr(s, "get_unverified_chain", None) or getattr(s._sslobj, "get_unverified_chain", None)
    if getter is None:
        return []
    try:
        chain = getter() or []
    except (ssl.SSLError, ValueError):
        return []
    return [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in chain]


def scan_tls(host: str, port: int = 443, timeout: float = 5.0, groups: list[int] | None = None,
             starttls: str | None = None) -> TlsResult:
    """Full handshake for version + chain, then one HRR probe per group.

    If the full handshake fails (e.g. a Modbus/TCP Security server that insists on a client
    certificate under TLS 1.2), the group probes still run, because they stop before authentication.
    """
    res = TlsResult(host, port, starttls=starttls)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handshake_ok = False
    try:
        with open_tls_socket(host, port, timeout, starttls) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
            res.tls_version = s.version()
            res.cert_der = s.getpeercert(binary_form=True)
            res.chain_der = peer_chain(s)
            handshake_ok = True
        if starttls:
            res.starttls_offered = True
    except NoStartTLS as e:
        res.starttls_offered, res.error = False, str(e)
        return res
    except (OSError, ssl.SSLError, ConnectionError) as e:
        res.error = f"full handshake failed: {e}"
    todo = groups or list(GROUPS)
    with ThreadPoolExecutor(max_workers=len(todo)) as pool:  # one short-lived connection per group
        supported = list(pool.map(lambda g: probe_group(host, port, g, timeout, starttls=starttls), todo))
    for g, ok in zip(todo, supported):
        if ok:
            res.groups.append(GROUPS[g])
            if g in PQ_GROUPS:
                res.pq_groups.append(GROUPS[g])
    res.reachable = handshake_ok or bool(res.groups)
    if starttls and res.reachable:
        res.starttls_offered = True
    return res
