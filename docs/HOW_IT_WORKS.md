# How kemprobe detects ML-KEM without doing ML-KEM

## The problem
To ask a server "do you support X25519MLKEM768?", the obvious way is to offer it in a real TLS 1.3 handshake. That needs a TLS library that can actually *do* ML-KEM, such as OpenSSL 3.5+, BoringSSL or AWS-LC. Most Python installs ship an older OpenSSL, and it also means generating a 1,184-byte ML-KEM public key for every probe.

## Background: TLS 1.3 key share negotiation
In TLS 1.3 the client's first message (ClientHello) carries two related extensions:

| Extension | Meaning |
|---|---|
| `supported_groups` (10) | "These are the key-exchange groups I can do", e.g. `X25519MLKEM768 (0x11EC), x25519 (0x001D)` |
| `key_share` (51) | "Here are public keys for *some* of those groups", usually just one, to save a round trip |

The server picks a group. If the client already sent a key for it, the server replies with a normal ServerHello. If the server wants a group the client listed but **did not send a key for**, RFC 8446 §4.1.4 says the server answers with a **HelloRetryRequest (HRR)**, a ServerHello whose `random` field is a fixed magic value (SHA-256 of "HelloRetryRequest"). Its `key_share` extension contains just the 2-byte `selected_group`, meaning "please retry with a key for this one".

## The trick
kemprobe sends a ClientHello where:

1. `supported_groups` contains **only the one group under test** (say `0x11EC`), and
2. `key_share` is **empty**.

The server now has only two legal options:

- It supports `0x11EC`, so it **must** send an HRR with `selected_group = 0x11EC`. → **supported**
- It doesn't, so there is no shared group, and it sends a `handshake_failure` alert (40). → **not supported**

kemprobe reads that first record and closes the connection. It never sends a key, never derives secrets and never finishes a handshake. That is why it works on any Python with no PQ crypto library, and why each probe costs one small packet each way. Repeating it for each group (ML-KEM hybrids, pure ML-KEM, the older Kyber draft, classical curves) gives the server's full supported-group list. The probes run in parallel.

## Edge cases worth knowing (interview questions)
- **Why does an empty key_share not break the handshake?** RFC 8446 explicitly allows it: a client may send an empty `client_shares` vector to ask the server which group it wants, at the cost of an extra round trip.
- **Can a server answer with a ServerHello instead of an HRR?** Only if the client sent a key for the chosen group. With an empty key_share it can't, but the parser accepts both forms anyway.
- **What about middleboxes or TLS 1.2-only servers?** They return an alert or something that isn't a ServerHello, so the group is reported as not supported. The separate normal handshake still records the negotiated version, and anything below TLS 1.3 is flagged, because ML-KEM groups only exist in TLS 1.3.
- **Server preference vs. support.** This method tests *support*, one group at a time. It does not show which group the server would *prefer* if offered several. That is a different question, answered by offering several groups at once.
- **Why hybrid (X25519 + ML-KEM-768)?** If ML-KEM turned out to have a flaw, X25519 still protects the session; if a quantum computer breaks X25519, ML-KEM still does. The shared secret combines both.

## SSH
SSH is simpler. Right after the version banners, both sides send `SSH_MSG_KEXINIT` (message 20) **in the clear**, listing their algorithms in preference order. kemprobe reads the server's list and disconnects, without logging in. `mlkem768x25519-sha256` (OpenSSH 9.9+) and `sntrup761x25519-sha512` (OpenSSH 9.0+) are the post-quantum hybrid key exchanges.

## OPC UA
OPC UA (IEC 62541) does not use TLS on `opc.tcp`. It has its own secure channel, protected by a **SecurityPolicy** that fixes the algorithms: for example `Basic256Sha256` (RSA-OAEP key transport, RSA signatures) or the 1.05 `ECC_nistP256_*` policies. A client discovers what a server offers by calling **GetEndpoints** over a channel with policy `None`. Servers must allow this, because the client cannot pick a secure endpoint before it knows the list.

kemprobe speaks the binary protocol directly:

1. `HEL` → `ACK`: agree buffer sizes and send the endpoint URL. Some servers (e.g. Eclipse Milo) reject a URL without their path, so `opc.tcp://host:port/path` is honoured.
2. `OPN` with policy `None` → OpenSecureChannelResponse (channel id + token id).
3. `MSG` GetEndpoints → list of endpoints, each with SecurityMode, SecurityPolicyUri, the server's application certificate and the user-token types.
4. `CLO` and disconnect.

No session is created, nobody logs in and no process data is read. The OPC UA policies seen in practice (RSA, ECC and RSA-DH families) all rely on classical public-key crypto, so a secured OPC UA channel recorded today is a harvest-now-decrypt-later target. Until PQ policies are standardised and deployed, the practical mitigations are network segmentation and carrying OPC UA through a PQ-hybrid tunnel. The server certificate field may hold the whole chain concatenated, so kemprobe splits it on DER boundaries.

## Why key exchange is rated higher risk than signatures
An attacker can *record* encrypted traffic today and decrypt it once a quantum computer exists ("harvest now, decrypt later"), so key exchange protects confidentiality retroactively. A signature only has to resist forgery **at the moment of the handshake**, so classical certificates become a problem later, when quantum computers are actually running. That is why kemprobe rates missing ML-KEM as **high** and classical certificate chains as **medium**.
