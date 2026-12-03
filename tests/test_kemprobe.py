import datetime as dt
import socket
import struct
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from kemprobe import tls
from kemprobe.agent import rule_plan
from kemprobe.certs import inspect_cert
from kemprobe.inventory import assess_ssh, assess_tls, parse_target, to_csv, to_markdown
from kemprobe.ssh import SshResult, parse_kexinit, scan_ssh


def serve_once(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        with conn:
            handler(conn)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def fake_hrr(group: int) -> bytes:
    ext = struct.pack("!HHH", 0x0033, 2, group) + struct.pack("!HHH", 0x002B, 2, 0x0304)
    body = b"\x03\x03" + tls.HRR_RANDOM + b"\x00" + b"\x13\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def tls_server(supported: set[int]):
    def h(conn):
        groups = tls.parse_client_hello_groups(tls._recv_record(conn))
        match = [g for g in groups if g in supported]
        conn.sendall(fake_hrr(match[0]) if match else b"\x15\x03\x03\x00\x02\x02\x28")
    return h


def test_client_hello_roundtrip():
    rec = tls.build_client_hello("example.com", [0x11EC, 0x001D])
    assert rec[0] == 0x16 and struct.unpack("!H", rec[3:5])[0] == len(rec) - 5
    assert tls.parse_client_hello_groups(rec) == [0x11EC, 0x001D]


def test_parse_hrr_and_alert():
    r = tls.parse_server_reply(fake_hrr(0x11EC))
    assert r.kind == "hrr" and r.group == 0x11EC
    assert tls.parse_server_reply(b"\x15\x03\x03\x00\x02\x02\x28").kind == "alert"


def test_probe_detects_mlkem():
    port = serve_once(tls_server({0x11EC}))
    assert tls.probe_group("127.0.0.1", port, 0x11EC, timeout=2)


def test_probe_rejects_classic_only_server():
    port = serve_once(tls_server({0x001D}))
    assert not tls.probe_group("127.0.0.1", port, 0x11EC, timeout=2)


def kexinit(kex, hostkeys):
    lists = [kex, hostkeys, ["aes256-gcm@openssh.com"]] * 1 + [["x"]] * 7
    payload = b"\x14" + b"\x00" * 16 + b"".join(struct.pack("!I", len(",".join(l))) + ",".join(l).encode() for l in lists) + b"\x00" * 5
    pad = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def test_parse_kexinit():
    pkt = kexinit(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519"])
    lists = parse_kexinit(pkt[5:])
    assert lists[0][0] == "mlkem768x25519-sha256" and lists[1] == ["ssh-ed25519"]


def test_scan_ssh_fake_server():
    def h(conn):
        conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n" + kexinit(["mlkem768x25519-sha256", "curve25519-sha256"], ["ssh-ed25519", "rsa-sha2-512"]))
        conn.recv(100)
    r = scan_ssh("127.0.0.1", serve_once(h), timeout=2)
    assert r.reachable and r.pq_kex == ["mlkem768x25519-sha256"]
    a = assess_ssh(r)
    assert a.risk == "medium"  # PQ KEX ok, classical host keys remain


def test_ssh_without_pq_is_high_and_dsa_critical():
    a = assess_ssh(SshResult("h", 22, kex=["diffie-hellman-group14-sha256"], host_keys=["ssh-dss"]))
    assert a.risk == "critical" and any(f.risk == "high" for f in a.findings)


def make_cert(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.local")])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER)


def test_cert_inventory_and_tls_assessment():
    weak = inspect_cert(make_cert(rsa.generate_private_key(65537, 1024)))
    assert weak.key_type == "RSA" and weak.key_bits == 1024 and not weak.quantum_safe
    ecc = inspect_cert(make_cert(ec.generate_private_key(ec.SECP256R1())))
    assert ecc.key_type == "ECDSA-secp256r1"

    a = assess_tls(tls.TlsResult("h", 443, tls_version="TLSv1.3", groups=["X25519MLKEM768", "x25519"],
                                 pq_groups=["X25519MLKEM768"], cert_der=make_cert(ec.generate_private_key(ec.SECP256R1()))))
    assert a.risk == "medium"
    b = assess_tls(tls.TlsResult("old", 443, tls_version="TLSv1.2", groups=["x25519"],
                                 cert_der=make_cert(rsa.generate_private_key(65537, 1024))))
    assert b.risk == "critical"
    md, csv = to_markdown([a, b]), to_csv([a, b])
    assert "1/2" in md and "X25519MLKEM768" in csv
    assert "CRITICAL" in rule_plan([a, b])


def test_parse_target():
    assert parse_target("ssh://github.com") == ("ssh", "github.com", 22)
    assert parse_target("bank.example:8443") == ("tls", "bank.example", 8443)


def test_plan_falls_back_on_api_error(monkeypatch):
    import sys
    import types

    from kemprobe import agent

    class Boom:
        def __init__(self, *a, **k):
            raise RuntimeError("401 invalid x-api-key")

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-bad")
    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=Boom))
    a = assess_ssh(SshResult("h", 22, kex=["curve25519-sha256"], host_keys=["ssh-ed25519"]))
    plan, mode = agent.migration_plan([a])
    assert mode.startswith("rules (Claude unavailable") and "HIGH" in plan


def make_chain():
    from cryptography.x509 import BasicConstraints
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = rsa.generate_private_key(65537, 1024)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Weak Intermediate CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(2).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(BasicConstraints(ca=True, path_length=None), critical=True).sign(ca_key, hashes.SHA256()))
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")]))
            .issuer_name(ca_name).public_key(leaf_key.public_key()).serial_number(3)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=30)).sign(ca_key, hashes.SHA256()))
    return [c.public_bytes(serialization.Encoding.DER) for c in (leaf, ca)]


def test_full_chain_is_inventoried():
    chain = make_chain()
    a = assess_tls(tls.TlsResult("h", 443, tls_version="TLSv1.3", groups=["X25519MLKEM768"],
                                 pq_groups=["X25519MLKEM768"], cert_der=chain[0], chain_der=chain))
    assert [c["key_type"] for c in a.details["chain"]] == ["ECDSA-secp256r1", "RSA"]
    assert a.risk == "critical"  # RSA-1024 intermediate
    assert any(f.area == "chain" and "RSA-1024" in f.message for f in a.findings)


def test_scan_runs_in_parallel_and_keeps_order(monkeypatch):
    import time

    from kemprobe import inventory

    def slow(target, timeout=5.0):
        time.sleep(0.3)
        return inventory.Asset(target, "tls", False)

    monkeypatch.setattr(inventory, "scan_one", slow)
    t0 = time.perf_counter()
    out = inventory.scan([f"h{i}" for i in range(8)], workers=8)
    assert time.perf_counter() - t0 < 1.0
    assert [a.target for a in out] == [f"h{i}" for i in range(8)]


def test_split_concatenated_der_chain():
    from kemprobe.certs import split_der_chain
    chain = make_chain()
    parts = split_der_chain(chain[0] + chain[1])
    assert parts == chain
    assert [inspect_cert(p).key_type for p in parts] == ["ECDSA-secp256r1", "RSA"]


def test_one_bad_target_does_not_crash_the_run(monkeypatch):
    from kemprobe import inventory

    def boom(target, timeout=5.0):
        raise ValueError("garbage from server")

    monkeypatch.setattr(inventory, "_scan_one", boom)
    a = inventory.scan_one("plc:4840")
    assert not a.reachable and "garbage" in a.findings[0].message


def test_opcua_policy_families():
    from kemprobe.opcua import policy_risk
    assert policy_risk("Basic128Rsa15")[0] == "critical"
    assert policy_risk("ECC_nistP256_AesGcm")[0] == "high"
    assert policy_risk("RSA_DH_ChaChaPoly")[0] == "high"
    assert policy_risk("Something_New")[0] == "medium"
