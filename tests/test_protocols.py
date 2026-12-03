"""Integration tests against real local servers: OpenSSL (via Python ssl), asyncua OPC UA, fake SMTP."""
import asyncio
import datetime as dt
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from kemprobe import tls
from kemprobe.inventory import assess_opcua, assess_tls, parse_target, scan_one
from kemprobe.opcua import scan_opcua

OPENSSL_HAS_MLKEM = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def rsa_cert(cn="test", bits=2048, uri=None):
    key = rsa.generate_private_key(65537, bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
         .not_valid_after(now + dt.timedelta(days=30)))
    if uri:
        b = b.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), False)
    return key, b.sign(key, hashes.SHA256())


def write_pem(tmp_path, key, cert):
    k, c = tmp_path / "key.pem", tmp_path / "cert.pem"
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(c), str(k)


def serve_forever(handler):
    """Accept connections until the test ends; each handled in its own thread."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=_safe, args=(handler, conn), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv


def _safe(handler, conn):
    try:
        with conn:
            handler(conn)
    except Exception:
        pass


def tls_handler(ctx, preamble=None):
    def h(conn):
        if preamble:
            preamble(conn)
        with ctx.wrap_socket(conn, server_side=True) as s:
            s.recv(1)
    return h


def test_real_openssl_server_groups_and_version(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*write_pem(tmp_path, *rsa_cert("openssl-test")))
    srv = serve_forever(tls_handler(ctx))
    port = srv.getsockname()[1]
    try:
        r = tls.scan_tls("127.0.0.1", port, timeout=3)
    finally:
        srv.close()
    assert r.reachable and r.tls_version == "TLSv1.3"
    assert "x25519" in r.groups and "secp256r1" in r.groups
    assert ("X25519MLKEM768" in r.pq_groups) == OPENSSL_HAS_MLKEM
    a = assess_tls(r)
    assert a.details["certificate"]["key_type"] == "RSA" and a.details["certificate"]["key_bits"] == 2048


def test_modbus_security_mutual_tls_still_probed(tmp_path):
    """Port-802 servers demand a client certificate; group probes stop before that."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*write_pem(tmp_path, *rsa_cert("modbus-gw")))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=rsa_cert("some-other-ca")[1].public_bytes(serialization.Encoding.PEM).decode())
    srv = serve_forever(tls_handler(ctx))
    port = srv.getsockname()[1]
    try:
        a = scan_one(f"modbus-tls://127.0.0.1:{port}", timeout=3)
    finally:
        srv.close()
    assert a.service == "modbus-tls" and a.reachable
    assert "x25519" in a.details["groups"]
    assert any(f.area == "key-exchange" for f in a.findings)


def smtp_preamble(starttls=True):
    def pre(conn):
        f = conn.makefile("rb", buffering=0)
        conn.sendall(b"220 mx.test ESMTP\r\n")
        f.readline()  # EHLO
        conn.sendall(b"250-mx.test\r\n250-SIZE 1000\r\n" + (b"250 STARTTLS\r\n" if starttls else b"250 8BITMIME\r\n"))
        if not starttls:
            f.readline()
            raise ConnectionError("client gave up, as expected")
        f.readline()  # STARTTLS
        conn.sendall(b"220 go ahead\r\n")
    return pre


def test_smtp_starttls_real_tls(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*write_pem(tmp_path, *rsa_cert("mx.test")))
    srv = serve_forever(tls_handler(ctx, smtp_preamble()))
    port = srv.getsockname()[1]
    try:
        a = scan_one(f"smtp://127.0.0.1:{port}", timeout=3)
    finally:
        srv.close()
    assert a.service == "smtp" and a.details["tls_version"] == "TLSv1.3"
    assert "x25519" in a.details["groups"]


def test_smtp_without_starttls_is_high():
    srv = serve_forever(smtp_preamble(starttls=False))
    port = srv.getsockname()[1]
    try:
        a = scan_one(f"smtp://127.0.0.1:{port}", timeout=3)
    finally:
        srv.close()
    assert a.risk == "high" and "cleartext" in a.findings[0].message


def test_opcua_real_asyncua_server():
    pytest.importorskip("asyncua")
    from asyncua import Server, ua

    key, cert = rsa_cert("test-plc", uri="urn:freeopcua:python:server")
    with socket.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]
    ready, stop = threading.Event(), threading.Event()

    async def main():
        srv = Server()
        await srv.init()
        srv.set_endpoint(f"opc.tcp://127.0.0.1:{port}")
        await srv.load_certificate(cert.public_bytes(serialization.Encoding.DER))
        await srv.load_private_key(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
        srv.set_security_policy([ua.SecurityPolicyType.NoSecurity,
                                 ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
                                 ua.SecurityPolicyType.Aes256Sha256RsaPss_SignAndEncrypt])
        async with srv:
            ready.set()
            while not stop.is_set():
                await asyncio.sleep(0.05)

    t = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    t.start()
    assert ready.wait(30), "asyncua server did not start"
    try:
        r = scan_opcua("127.0.0.1", port, timeout=5)
    finally:
        stop.set()
        t.join(10)
    assert r.reachable, r.error
    pols = {(e.security_mode, e.security_policy) for e in r.endpoints}
    assert {("None", "None"), ("SignAndEncrypt", "Basic256Sha256"), ("SignAndEncrypt", "Aes256_Sha256_RsaPss")} <= pols
    a = assess_opcua(r)
    areas = {f.area: f.risk for f in a.findings}
    assert areas["opcua-policy"] == "high" and areas["key-exchange"] == "high"
    assert a.details["certificate"]["key_bits"] == 2048


def test_opcua_unreachable():
    with socket.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]
    assert not scan_opcua("127.0.0.1", port, timeout=1).reachable


def test_schemes():
    assert parse_target("opc.tcp://plc.local:4840/freeopcua/server") == ("opc.tcp", "plc.local", 4840)
    assert parse_target("opcua://plc") == ("opcua", "plc", 4840)
    assert parse_target("mqtts://broker") == ("mqtts", "broker", 8883)
    assert parse_target("modbus-tls://gw") == ("modbus-tls", "gw", 802)
    assert parse_target("smtp://mx:587") == ("smtp", "mx", 587)
    with pytest.raises(ValueError):
        parse_target("ftp://x")
