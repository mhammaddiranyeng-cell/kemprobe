# PQC migration plan (rule-based)

1. **HIGH** `github.com:443` — No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later. _Action:_ Enable hybrid X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, or a CDN/LB that supports it); for SSH upgrade to OpenSSH 9.9+ for mlkem768x25519-sha256.
2. **MEDIUM** `cloudflare.com:443` — ecdsa-with-SHA256 / ECDSA-secp256r1 signature is quantum-vulnerable; plan ML-DSA migration. _Action:_ Inventory the issuing CA; plan ML-DSA or composite certificates once your CA and clients support them; keep RSA ≥ 3072 / ECDSA P-384 meanwhile.
3. **MEDIUM** `google.com:443` — ecdsa-with-SHA256 / ECDSA-secp256r1 signature is quantum-vulnerable; plan ML-DSA migration. _Action:_ Inventory the issuing CA; plan ML-DSA or composite certificates once your CA and clients support them; keep RSA ≥ 3072 / ECDSA P-384 meanwhile.
4. **MEDIUM** `github.com:443` — ecdsa-with-SHA256 / ECDSA-secp256r1 signature is quantum-vulnerable; plan ML-DSA migration. _Action:_ Inventory the issuing CA; plan ML-DSA or composite certificates once your CA and clients support them; keep RSA ≥ 3072 / ECDSA P-384 meanwhile.
5. **MEDIUM** `github.com:22` — Host keys are classical (RSA/ECDSA/Ed25519); quantum-vulnerable signatures. _Action:_ Rotate to Ed25519 now and track OpenSSH PQ signature support; remove DSA keys immediately.
