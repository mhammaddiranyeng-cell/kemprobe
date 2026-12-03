# PQC readiness report

**4/7** endpoints offer post-quantum key exchange.

| Target | Service | Risk | PQ key exchange | Signature / host key |
|---|---|---|---|---|
| github.com:443 | tls | **high** | ❌ none | ecdsa-with-SHA256 |
| milo.digitalpetri.com:62541 | opcua | **high** | ❌ none (17 classical policies + None) | sha256WithRSAEncryption |
| opcuademo.sterfive.com:26543 | opcua | **high** | ❌ none (3 classical policies + None) | sha256WithRSAEncryption |
| cloudflare.com:443 | tls | **medium** | X25519MLKEM768, X25519Kyber768Draft00 | ecdsa-with-SHA256 |
| github.com:22 | ssh | **medium** | mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com | ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512 |
| gmail-smtp-in.l.google.com:25 | smtp | **medium** | X25519MLKEM768, MLKEM1024 | ecdsa-with-SHA256 |
| test.mosquitto.org:8883 | mqtts | **medium** | X25519MLKEM768 | sha256WithRSAEncryption |

## Findings

- `cloudflare.com:443` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `cloudflare.com:443` **ok** [key-exchange] PQ hybrid key exchange supported: X25519MLKEM768, X25519Kyber768Draft00
- `github.com:443` **high** [key-exchange] No ML-KEM key exchange: traffic is exposed to harvest-now-decrypt-later
- `github.com:443` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `github.com:22` **medium** [host-key] Host keys are classical (RSA/ECDSA/Ed25519); quantum-vulnerable signatures
- `github.com:22` **ok** [key-exchange] PQ hybrid KEX offered: mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com
- `gmail-smtp-in.l.google.com:25` **medium** [chain] Every certificate in the served chain is quantum-vulnerable: ECDSA-secp256r1 ← ECDSA-secp256r1 ← ECDSA-secp384r1
- `gmail-smtp-in.l.google.com:25` **ok** [key-exchange] PQ hybrid key exchange supported: X25519MLKEM768, MLKEM1024
- `test.mosquitto.org:8883` **medium** [certificate] sha256WithRSAEncryption / RSA signature is quantum-vulnerable; plan ML-DSA migration
- `test.mosquitto.org:8883` **ok** [key-exchange] PQ hybrid key exchange supported: X25519MLKEM768
- `milo.digitalpetri.com:62541` **high** [opcua-policy] Endpoint with SecurityPolicy None: messages are neither signed nor encrypted
- `milo.digitalpetri.com:62541` **high** [key-exchange] OPC UA channel keys are protected only by classical crypto (Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss, Basic256Sha256, ECC_brainpoolP256r1_AesGcm, ECC_brainpoolP256r1_ChaChaPoly, ECC_brainpoolP384r1_AesGcm, ECC_brainpoolP384r1_ChaChaPoly, ECC_curve25519_AesGcm, ECC_curve25519_ChaChaPoly, ECC_curve448_AesGcm, ECC_curve448_ChaChaPoly, ECC_nistP256_AesGcm, ECC_nistP256_ChaChaPoly, ECC_nistP384_AesGcm, ECC_nistP384_ChaChaPoly, RSA_DH_AesGcm, RSA_DH_ChaChaPoly): recorded plant traffic is exposed to harvest-now-decrypt-later
- `milo.digitalpetri.com:62541` **medium** [opcua-auth] Anonymous user tokens accepted on a secured endpoint
- `milo.digitalpetri.com:62541` **medium** [certificate] Application certificate RSA-2048 is quantum-vulnerable
- `opcuademo.sterfive.com:26543` **high** [opcua-policy] Endpoint with SecurityPolicy None: messages are neither signed nor encrypted
- `opcuademo.sterfive.com:26543` **high** [key-exchange] OPC UA channel keys are protected only by classical crypto (Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss, Basic256Sha256): recorded plant traffic is exposed to harvest-now-decrypt-later
- `opcuademo.sterfive.com:26543` **medium** [opcua-auth] Anonymous user tokens accepted on a secured endpoint
- `opcuademo.sterfive.com:26543` **medium** [certificate] Application certificate RSA-2048 is quantum-vulnerable
