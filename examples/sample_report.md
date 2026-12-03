# PQC readiness report

**3/4** endpoints offer post-quantum key exchange.

| Target | Service | Risk | PQ key exchange | Signature / host key |
|---|---|---|---|---|
| github.com:443 | tls | **high** | ❌ none | ecdsa-with-SHA256 |
| cloudflare.com:443 | tls | **medium** | X25519MLKEM768, X25519Kyber768Draft00 | ecdsa-with-SHA256 |
| google.com:443 | tls | **medium** | X25519MLKEM768, MLKEM1024 | ecdsa-with-SHA256 |
| github.com:22 | ssh | **medium** | mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512 |

## Findings

- `cloudflare.com:443` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `cloudflare.com:443` **ok** [key-exchange] PQ hybrid key exchange supported: X25519MLKEM768, X25519Kyber768Draft00
- `google.com:443` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `google.com:443` **ok** [key-exchange] PQ hybrid key exchange supported: X25519MLKEM768, MLKEM1024
- `github.com:443` **high** [key-exchange] No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later
- `github.com:443` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `github.com:22` **medium** [host-key] Host keys are classical (RSA/ECDSA/Ed25519); quantum-vulnerable signatures
- `github.com:22` **ok** [key-exchange] PQ hybrid KEX offered: mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com
