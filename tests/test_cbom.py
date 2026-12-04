import json

import pytest

from kemprobe import cli, tls
from kemprobe.cbom import to_cyclonedx
from kemprobe.inventory import Asset, assess_opcua, assess_ssh, assess_tls
from kemprobe.opcua import Endpoint, OpcUaResult
from kemprobe.ssh import SshResult
from tests.test_kemprobe import make_chain


def sample_assets():
    chain = make_chain()
    t = assess_tls(tls.TlsResult("bank.example", 443, tls_version="TLSv1.3",
                                 groups=["X25519MLKEM768", "x25519", "secp256r1"], pq_groups=["X25519MLKEM768"],
                                 cert_der=chain[0], chain_der=chain))
    s = assess_ssh(SshResult("bastion", 22, kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"],
                             host_keys=["ssh-ed25519", "rsa-sha2-512"]))
    o = assess_opcua(OpcUaResult("plc", 4840, endpoints=[
        Endpoint("opc.tcp://plc:4840", "None", "None", ["Anonymous"], 0, chain[0] + chain[1]),
        Endpoint("opc.tcp://plc:4840", "SignAndEncrypt", "Basic256Sha256", ["UserName"], 80, chain[0] + chain[1]),
    ]))
    down = Asset("gone:443", "tls", False)
    return [t, s, o, down]


def test_cbom_is_valid_cyclonedx_1_6():
    validation = pytest.importorskip("cyclonedx.validation.json")
    from cyclonedx.schema import SchemaVersion
    v = validation.JsonStrictValidator(SchemaVersion.V1_6)
    doc = to_cyclonedx(sample_assets())
    assert v.validate_str(json.dumps(doc)) is None
    # negative control: the validator really rejects a broken CBOM
    doc["components"][0]["cryptoProperties"]["assetType"] = "not-a-type"
    assert v.validate_str(json.dumps(doc)) is not None


def test_cbom_structure_and_quantum_levels():
    doc = to_cyclonedx(sample_assets())
    comps = {c["bom-ref"]: c for c in doc["components"]}
    assert len(comps) == len(doc["components"])  # algorithms and certs are de-duplicated
    for dep in doc["dependencies"]:
        assert dep["ref"] in comps and all(r in comps for r in dep["dependsOn"])
    alg = lambda n: comps[f"algorithm:{n}"]["cryptoProperties"]["algorithmProperties"]
    assert alg("X25519MLKEM768")["primitive"] == "kem" and alg("X25519MLKEM768")["nistQuantumSecurityLevel"] == 3
    assert alg("x25519")["nistQuantumSecurityLevel"] == 0
    assert alg("ssh-ed25519")["primitive"] == "signature"
    protocols = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "protocol"]
    assert {p["cryptoProperties"]["protocolProperties"]["type"] for p in protocols} == {"tls", "ssh", "other"}
    opc = next(p for p in protocols if p["name"].startswith("OPC UA"))
    assert {"name": "Basic256Sha256"} in opc["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(certs) == 2  # same leaf + intermediate seen on TLS and OPC UA
    assert not any("gone" in c["name"] for c in doc["components"])  # unreachable endpoints are skipped


@pytest.mark.parametrize("fail_on,code", [("critical", 1), ("high", 1), ("never", 0)])
def test_cli_fail_on_and_cbom(tmp_path, monkeypatch, fail_on, code):
    monkeypatch.setattr(cli, "scan", lambda targets, timeout, workers: sample_assets())
    out = tmp_path / "inv"
    rc = cli.main(["x", "--out", str(out), "--fail-on", fail_on, "-q"])
    assert rc == code
    assert json.loads((tmp_path / "inv.cdx.json").read_text())["specVersion"] == "1.6"


def test_cli_passes_when_below_threshold(monkeypatch):
    ok = assess_ssh(SshResult("h", 22, kex=["mlkem768x25519-sha256"], host_keys=["ssh-ed25519"]))  # medium
    monkeypatch.setattr(cli, "scan", lambda targets, timeout, workers: [ok])
    assert cli.main(["x", "--fail-on", "high", "-q"]) == 0
    assert cli.main(["x", "--fail-on", "medium", "-q"]) == 1
