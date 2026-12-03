# kemprobe

[![CI](https://github.com/mhammaddiranyeng-cell/kemprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/mhammaddiranyeng-cell/kemprobe/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)

**A post-quantum readiness inventory for whole estates, not just one website.** `kemprobe` probes TLS and SSH endpoints for **ML-KEM (FIPS 203) hybrid key exchange**, inventories the **full served certificate chain** and **SSH host-key types**, scores *harvest-now-decrypt-later* exposure, and outputs a crypto inventory (JSON / CSV / Markdown) plus a prioritised migration plan, written by Claude or by built-in rules.

> Status: **alpha (0.2)**. Formerly `pqcscan`; renamed because [Anvil Secure's pqcscan](https://openwall.com/lists/oss-security/2025/07/10/1) already uses that name.

## Real output (Dec 2026)

```bash
kemprobe cloudflare.com google.com github.com ssh://github.com --plan
```

| Target | Service | Risk | PQ key exchange | Signature / host key |
|---|---|---|---|---|
| github.com:443 | tls | **high** | ❌ none | ecdsa-with-SHA256 |
| cloudflare.com:443 | tls | **medium** | X25519MLKEM768, X25519Kyber768Draft00 | ecdsa-with-SHA256 |
| google.com:443 | tls | **medium** | X25519MLKEM768, MLKEM1024 | ecdsa-with-SHA256 |
| github.com:22 | ssh | **medium** | mlkem768x25519-sha256, sntrup761x25519-sha512 | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512 |

Chains: all three HTTPS sites serve `ECDSA-P256 ← ECDSA-P256 ← ECDSA-P384`, so key exchange is moving to post-quantum but certificates are still entirely classical.
Full sample: [`report.md`](examples/sample_report.md) · [`json`](examples/sample_report.json) · [`csv`](examples/sample_report.csv) · [`plan`](examples/sample_report.plan.md)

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
kemprobe -f targets.txt --workers 32 --out inventory --plan   # inventory.{json,csv,md,plan.md}
export ANTHROPIC_API_KEY=...                                  # optional; any API error falls back to rules
```

Targets are `host[:port]` for TLS and `ssh://host[:port]` for SSH. The exit code is `1` if any **critical** finding exists, so it can gate CI/CD. As a library: `from kemprobe.inventory import scan`.

> Only scan systems you own or are authorised to assess. Each probe is light: one ClientHello per group, one TLS handshake for the chain, and one SSH KEXINIT read.

## How it compares

Good tools already answer "does this one server support ML-KEM?". Use them.

| Tool | Best at |
|---|---|
| [Anvil Secure pqcscan](https://openwall.com/lists/oss-security/2025/07/10/1) | Open-source PQC support scanner for SSH and TLS servers |
| [sslscan](https://github.com/rbsec/sslscan) | Fast listing of a server's ciphers and key-exchange groups, including X25519MLKEM768 |
| [testssl.sh](https://testssl.sh) | Deep, full TLS configuration audit of a server |
| [DigiCert PQC checker](https://www.digicert.com/pqc-checker) | Quick browser check of one website |

**What kemprobe focuses on instead** is the *inventory and migration* step a bank or telecom security team needs after that:

- **Estate-level output.** JSON, CSV and Markdown designed to feed a cryptographic inventory, with targets scanned in parallel.
- **A risk model, not just a list.** Missing PQ key exchange is scored as *harvest-now-decrypt-later* exposure (high); classical signatures and chains are medium; RSA < 2048, DSA and SHA-1 intermediates are critical.
- **The whole chain.** Every certificate the server sends is inventoried, not only the leaf.
- **A migration plan.** Claude, or deterministic rules offline, turns findings into prioritised, service-specific actions.
- **No PQ-capable OpenSSL needed.** The ML-KEM check speaks raw TLS 1.3; see [how it works](docs/HOW_IT_WORKS.md).
- **Coming next: industrial and IoT protocols** (OPC UA security policies, MQTT over TLS, Modbus/TCP Security on port 802, SMTP STARTTLS) and a **CycloneDX CBOM** export. These are where PQC tooling is thinnest.

## How it works (short)

| Check | Technique |
|---|---|
| **TLS ML-KEM** | A hand-built TLS 1.3 ClientHello lists *only* the group under test and sends an **empty key_share**. A server supporting the group must reply with a HelloRetryRequest naming it; otherwise it sends an alert. No keys are generated and no handshake completes. [Full explanation →](docs/HOW_IT_WORKS.md) |
| **Certificate chain** | One normal TLS handshake; every certificate the server sends is parsed with `cryptography` (signature algorithm, key type/size, expiry, ML-DSA/SLH-DSA OIDs). |
| **SSH** | Reads the server's pre-auth `KEXINIT`: KEX algorithms (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), host-key types and ciphers. No credentials are needed. |

## Development

```bash
pip install -e ".[dev]" && pytest -q
```
The tests start local fake TLS and SSH servers, so no internet is needed. CI runs on Python 3.10, 3.12 and 3.13.

## Roadmap
- [x] TLS ML-KEM groups, full chain, SSH KEX/host keys, parallel scans, Claude/rules plan
- [ ] OPC UA, MQTT/TLS, Modbus/TCP Security (802), SMTP/IMAP STARTTLS
- [ ] CycloneDX CBOM export and a reusable GitHub Action
- [ ] PyPI release

Apache-2.0 © 2026 Mhammad Ali Dirany
