# kemprobe

[![CI](https://github.com/mhammaddiranyeng-cell/kemprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/mhammaddiranyeng-cell/kemprobe/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

**A post-quantum readiness inventory for whole estates, including industrial and IoT systems.** `kemprobe` probes TLS, SSH, SMTP, MQTT, Modbus/TCP Security and **OPC UA** endpoints for **ML-KEM (FIPS 203) hybrid key exchange**, inventories the **full served certificate chain** and **SSH host-key types**, scores *harvest-now-decrypt-later* exposure, and outputs a crypto inventory: a **CycloneDX 1.6 CBOM**, JSON, CSV and Markdown, plus a prioritised migration plan written by Claude or by built-in rules. It ships as a CLI, a Python library and a **GitHub Action**.

> Status: **alpha (0.4)**. Formerly `pqcscan`; renamed because [Anvil Secure's pqcscan](https://openwall.com/lists/oss-security/2025/07/10/1) already uses that name.

## Real output (Dec 2026)

```bash
kemprobe -f examples/targets.txt --plan
```

| Target | Service | Risk | PQ key exchange | Signature / host key |
|---|---|---|---|---|
| github.com:443 | tls | **high** | ❌ none | ecdsa-with-SHA256 |
| milo.digitalpetri.com:62541 | **opcua** | **high** | ❌ none (17 classical policies + None) | sha256WithRSAEncryption |
| opcuademo.sterfive.com:26543 | **opcua** | **high** | ❌ none (3 classical policies + None) | sha256WithRSAEncryption |
| cloudflare.com:443 | tls | **medium** | X25519MLKEM768, X25519Kyber768Draft00 | ecdsa-with-SHA256 |
| github.com:22 | ssh | **medium** | mlkem768x25519-sha256, sntrup761x25519-sha512 | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512 |
| gmail-smtp-in.l.google.com:25 | **smtp** (STARTTLS) | **medium** | X25519MLKEM768, MLKEM1024 | ecdsa-with-SHA256 |
| test.mosquitto.org:8883 | **mqtts** | **medium** | X25519MLKEM768 | sha256WithRSAEncryption |

**The gap is industrial.** Web, mail and even a public MQTT broker already negotiate ML-KEM. Both public OPC UA reference servers offer only RSA/ECC policies (none of the 17 policies Eclipse Milo supports is post-quantum), plus an unencrypted `None` endpoint and anonymous logins. Certificates are classical everywhere.
Full sample: [`report.md`](examples/sample_report.md) · [**`CBOM (CycloneDX)`**](examples/sample_report.cdx.json) · [`json`](examples/sample_report.json) · [`csv`](examples/sample_report.csv) · [`plan`](examples/sample_report.plan.md)

## Study: how quantum-safe is the Lebanese web? (Dec 2026)

kemprobe measured **1,103 Lebanese (`.lb`) websites**: **54% already negotiate ML-KEM**, but 55% of those get it from Cloudflare's defaults. Without Cloudflare, Lebanon is at **35% vs 57%** for the global top 1,000. Only totals are published, with no organisations named. [Full results, method, validation and Arabic summary →](studies/lebanon-2026-12/README.md)

## Install

```bash
pip install kemprobe            # once published on PyPI
pip install "kemprobe[ai]"      # + Claude-written migration plans
# until then:
pip install "git+https://github.com/mhammaddiranyeng-cell/kemprobe"
```

## Usage

```bash
kemprobe bank.example.com ssh://bastion.example.com:2222 --out inventory
kemprobe -f targets.txt --workers 32 --out inventory --plan   # inventory.{cdx.json,json,csv,md,plan.md}
kemprobe -f targets.txt --cbom cbom.cdx.json --fail-on high -q # CI gate: exit 1 on any high/critical
export ANTHROPIC_API_KEY=...                                  # optional; any API error falls back to rules
```

| Target | Checks | Default port |
|---|---|---|
| `host[:port]`, `https://host` | TLS groups, version, full chain | 443 |
| `ssh://host[:port]` | SSH KEX + host keys | 22 |
| `smtp://host[:port]`, `submission://host` | SMTP **STARTTLS**, then TLS checks; flags servers with no STARTTLS | 25 / 587 |
| `smtps://host` | implicit-TLS mail | 465 |
| `mqtts://broker[:port]` | MQTT over TLS | 8883 |
| `modbus-tls://gw[:port]` (`mbaps://`) | Modbus/TCP Security (mutual TLS); groups are probed even when a client certificate is required | 802 |
| `opc.tcp://plc[:port][/path]` | OPC UA endpoint discovery: security modes and policies, application certificate (chain), user-token types | 4840 |

 `--fail-on critical|high|medium|low|never` sets which risk level makes the exit code `1` (default `critical`). As a library: `from kemprobe.inventory import scan`.

> Only scan systems you own or are authorised to assess, and take extra care on live OT networks: agree a window with operations. Each probe is light: one ClientHello per group, one TLS handshake for the chain, one SSH KEXINIT read, and one OPC UA GetEndpoints call on the unauthenticated discovery channel (no session, no reads of the address space). Plaintext Modbus is never touched.

## CycloneDX CBOM

`--out` (or `--cbom PATH`) writes a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) Cryptography Bill of Materials that can go straight into Dependency-Track or other CBOM tooling:

| CBOM asset | From |
|---|---|
| `protocol` | each endpoint: TLS (with version), SSH, or OPC UA SecureChannel (`other`, with its security policies as cipher suites) |
| `algorithm` | negotiated or offered key-exchange groups, SSH KEX and host-key algorithms, certificate signature algorithms. Each has a `primitive` (`kem`, `key-agree`, `signature`) and a **`nistQuantumSecurityLevel`** (ML-KEM-768 = 3, ML-KEM-1024 = 5, classical = 0) |
| `certificate` | every certificate in the served chain, with validity dates, SHA-256 fingerprint and references to its signature algorithm and public key |
| `related-crypto-material` | certificate public keys (type and size) |

Algorithms and certificates are de-duplicated across endpoints and linked through `dependencies`. kemprobe's verdicts are attached as `kemprobe:risk`, `kemprobe:pq-key-exchange` and `kemprobe:finding:*` properties. The tests validate the output against the official CycloneDX 1.6 JSON schema.

## GitHub Action

```yaml
# .github/workflows/pqc.yml
on:
  schedule: [{ cron: "0 6 * * 1" }]   # weekly
  workflow_dispatch:
jobs:
  pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mhammaddiranyeng-cell/kemprobe@main
        id: pqc
        with:
          targets: |
            api.example.com
            ssh://bastion.example.com
            smtp://mx.example.com
          fail-on: high                  # fail the job on harvest-now-decrypt-later exposure
          plan: true                     # Claude plan if ANTHROPIC_API_KEY is set in env
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
      - run: echo "worst risk = ${{ steps.pqc.outputs.risk }}, CBOM at ${{ steps.pqc.outputs.cbom }}"
```

The report appears in the job summary, and the report folder (including the CBOM) is uploaded as the `kemprobe-report` artifact. Inputs: `targets`, `targets-file`, `fail-on`, `plan`, `output-dir`, `upload-artifact`, `timeout`, `python-version`. Outputs: `risk`, `cbom`, `report`. This repo [tests the action on itself](.github/workflows/action-selftest.yml) every week against live servers.

## How it compares

Good tools already answer "does this one server support ML-KEM?". Use them.

| Tool | Best at |
|---|---|
| [Anvil Secure pqcscan](https://openwall.com/lists/oss-security/2025/07/10/1) | Open-source PQC support scanner for SSH and TLS servers |
| [sslscan](https://github.com/rbsec/sslscan) | Fast listing of a server's ciphers and key-exchange groups, including X25519MLKEM768 |
| [testssl.sh](https://testssl.sh) | Deep, full TLS configuration audit of a server |
| [DigiCert PQC checker](https://www.digicert.com/pqc-checker) | Quick browser check of one website |

**What kemprobe focuses on instead** is the *inventory and migration* step a bank or telecom security team needs after that:

- **Estate-level output.** A standards-based CycloneDX CBOM plus JSON, CSV and Markdown, with targets scanned in parallel and a ready-made GitHub Action for scheduled scans and CI gates.
- **A risk model, not just a list.** Missing PQ key exchange is scored as *harvest-now-decrypt-later* exposure (high); classical signatures and chains are medium; RSA < 2048, DSA and SHA-1 intermediates are critical.
- **The whole chain.** Every certificate the server sends is inventoried, not only the leaf.
- **A migration plan.** Claude, or deterministic rules offline, turns findings into prioritised, service-specific actions.
- **No PQ-capable OpenSSL needed.** The ML-KEM check speaks raw TLS 1.3; see [how it works](docs/HOW_IT_WORKS.md).
- **Industrial and IoT protocols.** OPC UA security policies and application certificates, MQTT over TLS, Modbus/TCP Security (port 802) and SMTP STARTTLS. This is where PQC tooling is thinnest and where systems stay in service for 20+ years.

## How it works (short)

| Check | Technique |
|---|---|
| **TLS ML-KEM** | A hand-built TLS 1.3 ClientHello lists *only* the group under test and sends an **empty key_share**. A server supporting the group must reply with a HelloRetryRequest naming it; otherwise it sends an alert. No keys are generated and no handshake completes. [Full explanation →](docs/HOW_IT_WORKS.md) |
| **Certificate chain** | One normal TLS handshake; every certificate the server sends is parsed with `cryptography` (signature algorithm, key type/size, expiry, ML-DSA/SLH-DSA OIDs). |
| **OPC UA** | Hello → OpenSecureChannel (policy None) → **GetEndpoints** → CloseSecureChannel, implemented directly in the OPC UA binary protocol. Classifies each policy (deprecated `Basic128Rsa15`/`Basic256` = critical; RSA/ECC = quantum-vulnerable; `None` = unencrypted), splits concatenated certificate chains and flags anonymous logins. |
| **STARTTLS / mutual TLS** | SMTP `EHLO`/`STARTTLS` before the ClientHello; for Modbus/TCP Security the HRR probe stops before client authentication, so it works without a client certificate. |
| **SSH** | Reads the server's pre-auth `KEXINIT`: KEX algorithms (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), host-key types and ciphers. No credentials are needed. |

## Development

```bash
pip install -e ".[dev]" && pytest -q
```
The tests run against **real local servers**: an OpenSSL TLS 1.3 server, a mutual-TLS "Modbus gateway", an SMTP server with STARTTLS, and an [asyncua](https://github.com/FreeOpcUa/opcua-asyncio) OPC UA server, plus fake SSH servers. No internet is needed. CI runs on Python 3.10, 3.12 and 3.13.

## Roadmap
- [x] TLS ML-KEM groups, full chain, SSH KEX/host keys, parallel scans, Claude/rules plan
- [x] OPC UA, MQTT/TLS, Modbus/TCP Security (802), SMTP STARTTLS
- [ ] IMAP/POP3 STARTTLS, LDAPS, RDP, IKEv2 (RFC 9370)
- [x] CycloneDX 1.6 CBOM export, `--fail-on` gate and a reusable GitHub Action
- [ ] PyPI release

Apache-2.0 © 2026 Mhammad Ali Dirany
