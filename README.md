# pqc-readiness-scanner

![CI](../../actions/workflows/ci.yml/badge.svg)

**Is your infrastructure ready for post-quantum cryptography?** `kemprobe` checks TLS and SSH endpoints for **ML-KEM (FIPS 203) hybrid key exchange**, inventories **certificate signature algorithms** and **SSH host-key types**, flags *harvest-now-decrypt-later* exposure, and produces a crypto inventory (JSON / CSV / Markdown) plus a prioritised migration plan — written by Claude, or by built-in rules offline.

Built for security teams in banks, telecoms and government (CBUAE, SAMA, NCA and EU NIS2 environments) that need a first **cryptographic bill of materials** before a PQC migration.

## Real output (Dec 2026)

```
$ python -m kemprobe cloudflare.com google.com github.com ssh://github.com --plan
```

| Target | Service | Risk | PQ key exchange | Signature / host key |
|---|---|---|---|---|
| github.com:443 | tls | **high** | ❌ none | ecdsa-with-SHA256 |
| cloudflare.com:443 | tls | **medium** | X25519MLKEM768, X25519Kyber768Draft00 | ecdsa-with-SHA256 |
| google.com:443 | tls | **medium** | X25519MLKEM768, MLKEM1024 | ecdsa-with-SHA256 |
| github.com:22 | ssh | **medium** | mlkem768x25519-sha256, sntrup761x25519-sha512 | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512 |

Full sample: [`examples/sample_report.md`](examples/sample_report.md), [`.json`](examples/sample_report.json), [`.csv`](examples/sample_report.csv), [`plan`](examples/sample_report.plan.md).

## How it works

| Check | Technique |
|---|---|
| **TLS ML-KEM support** | Hand-built TLS 1.3 ClientHello that lists *only* the group under test with an **empty key_share**. A server supporting it must reply with a HelloRetryRequest selecting that group; otherwise it alerts. No key material is generated, no handshake completed — works even where local OpenSSL has no ML-KEM. Groups: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768/1024, legacy Kyber draft, classical curves. |
| **Certificates** | Leaf cert via TLS, parsed with `cryptography`: signature algorithm, key type/size, expiry; recognises ML-DSA / SLH-DSA OIDs. |
| **SSH** | Reads the server's `KEXINIT` (pre-auth, no credentials): KEX algorithms (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), host-key types, ciphers. |
| **Risk model** | `high` = no PQ key exchange (recorded traffic can be decrypted later) · `medium` = classical signatures / TLS < 1.3 · `critical` = RSA < 2048 or DSA. |
| **Agent** | `--plan` sends the inventory to Claude for an executive summary and prioritised roadmap aligned with NIST FIPS 203/204/205 and CNSA 2.0; deterministic rule-based plan when offline. |

## Usage

```bash
pip install -r requirements.txt
python -m kemprobe bank.example.com ssh://bastion.example.com:2222 --out inventory
python -m kemprobe -f examples/targets.txt --out inventory --plan     # writes inventory.{json,csv,md,plan.md}
export ANTHROPIC_API_KEY=...                                         # optional: Claude-written plan
```

Exit code is `1` if any **critical** finding exists, so it can gate a CI/CD pipeline.

> Only scan systems you own or are authorised to assess. The probes are lightweight (one ClientHello per group, one SSH KEXINIT read).

## Tests

```bash
pytest -q
```
Spins up local fake TLS and SSH servers to test ML-KEM detection, HelloRetryRequest parsing, KEXINIT parsing, certificate classification and reporting — no internet required.

## Roadmap
- STARTTLS (SMTP/IMAP), RDP and IKEv2 (RFC 9370) probes
- CycloneDX CBOM export
- MCP server so an AI agent can run scans with an allow-list of targets

**Tech:** Python · raw TLS 1.3 / SSH wire protocol · `cryptography` · ML-KEM / ML-DSA (NIST PQC) · Claude API · pytest · GitHub Actions
