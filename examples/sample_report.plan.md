# PQC migration plan (rule-based)

1. **HIGH** `github.com:443` — No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later. _Action:_ Enable hybrid X25519MLKEM768 on the TLS terminator (OpenSSL 3.5+, BoringSSL/AWS-LC, or a CDN/load balancer that supports it).
2. **MEDIUM** `cloudflare.com:443` — Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1. _Action:_ Ask your CA for its ML-DSA / composite-certificate roadmap; replace weak or SHA-1 intermediates now; track which clients can validate PQ chains.
3. **MEDIUM** `google.com:443` — Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1. _Action:_ Ask your CA for its ML-DSA / composite-certificate roadmap; replace weak or SHA-1 intermediates now; track which clients can validate PQ chains.
4. **MEDIUM** `github.com:443` — Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1. _Action:_ Ask your CA for its ML-DSA / composite-certificate roadmap; replace weak or SHA-1 intermediates now; track which clients can validate PQ chains.
5. **MEDIUM** `github.com:22` — Host keys are classical (RSA/ECDSA/Ed25519); quantum-vulnerable signatures. _Action:_ Rotate to Ed25519 now and track OpenSSH PQ signature support; remove DSA keys immediately.
