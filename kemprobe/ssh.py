"""SSH algorithm negotiation probe: read the server's KEXINIT (no auth, no keys)."""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

PQ_KEX = {
    "mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
}
CLIENT_BANNER = b"SSH-2.0-kemprobe_0.4.1\r\n"


@dataclass
class SshResult:
    host: str
    port: int
    reachable: bool = True
    banner: str | None = None
    kex: list[str] = field(default_factory=list)
    host_keys: list[str] = field(default_factory=list)
    ciphers: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def pq_kex(self) -> list[str]:
        return [k for k in self.kex if k in PQ_KEX]


def parse_kexinit(payload: bytes) -> list[list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("not a KEXINIT packet")
    p, lists = 17, []
    for _ in range(10):
        n = struct.unpack("!I", payload[p:p + 4])[0]
        lists.append([x for x in payload[p + 4:p + 4 + n].decode().split(",") if x])
        p += 4 + n
    return lists


def _read_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("connection closed")
        buf += c
    return buf


def scan_ssh(host: str, port: int = 22, timeout: float = 5.0) -> SshResult:
    res = SshResult(host, port)
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(CLIENT_BANNER)
            line = b""
            while True:  # servers may send pre-banner lines
                line = b""
                while not line.endswith(b"\n"):
                    line += _read_exact(s, 1)
                if line.startswith(b"SSH-"):
                    break
            res.banner = line.decode(errors="replace").strip()
            length, pad = struct.unpack("!IB", _read_exact(s, 5))
            payload = _read_exact(s, length - 1)[: length - 1 - pad]
            lists = parse_kexinit(payload)
            res.kex, res.host_keys, res.ciphers = lists[0], lists[1], lists[2]
    except (OSError, ValueError, ConnectionError) as e:
        res.reachable, res.error = False, str(e)
    return res
