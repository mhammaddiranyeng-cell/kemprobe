"""Migration-plan agent: Claude turns the inventory into a prioritised PQC roadmap.

Without ANTHROPIC_API_KEY it falls back to a deterministic rule-based plan.
"""
from __future__ import annotations

import os

from .inventory import RISK_ORDER, Asset, to_json

SYSTEM = (
    "You are a post-quantum cryptography migration advisor for security teams in banks and telecoms. "
    "Given a JSON crypto inventory, write a concise Markdown migration plan: an executive summary, "
    "then prioritised actions (harvest-now-decrypt-later exposure first, then signatures/PKI), referencing "
    "the exact targets. Align with NIST FIPS 203/204/205, CNSA 2.0 timelines and crypto-agility. "
    "Only use facts present in the inventory."
)

ACTIONS = {
    "key-exchange/tls": "Enable hybrid X25519MLKEM768 on the TLS terminator (OpenSSL 3.5+, BoringSSL/AWS-LC, or a CDN/load balancer that supports it).",
    "key-exchange/ssh": "Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 first in KexAlgorithms.",
    "key-exchange/opcua": "The offered OPC UA policies are classical: segment the network, carry OPC UA over a PQ-hybrid tunnel (TLS 1.3 with X25519MLKEM768 or a PQ VPN), and track OPC Foundation PQC work for crypto-agile upgrades.",
    "key-exchange/mqtts": "Enable X25519MLKEM768 on the MQTT broker's TLS listener (e.g. Mosquitto or EMQX built against OpenSSL 3.5+) and check that devices' TLS stacks can negotiate it.",
    "key-exchange/modbus-tls": "Modbus/TCP Security runs over TLS: enable X25519MLKEM768 on the gateway or PLC TLS stack, or terminate on a PQ-capable proxy.",
    "key-exchange/smtp": "Enable X25519MLKEM768 on the MTA's TLS library (Postfix/Exim built against OpenSSL 3.5+).",
    "opcua-policy": "Disable SecurityPolicy None and the deprecated Basic128Rsa15 / Basic256 policies; keep Aes256_Sha256_RsaPss or Basic256Sha256 with SignAndEncrypt.",
    "opcua-auth": "Require UserName or X.509 user tokens on secured endpoints.",
    "chain": "Ask your CA for its ML-DSA / composite-certificate roadmap; replace weak or SHA-1 intermediates now; track which clients can validate PQ chains.",
    "certificate": "Inventory the issuing CA; plan ML-DSA or composite certificates once your CA and clients support them; keep RSA ≥ 3072 / ECDSA P-384 meanwhile.",
    "host-key": "Rotate to Ed25519 now and track OpenSSH PQ signature support; remove DSA keys immediately.",
    "protocol": "Move the endpoint to TLS 1.3 (ML-KEM groups are TLS 1.3-only) and require STARTTLS where it is optional.",
}


def rule_plan(assets: list[Asset]) -> str:
    lines = ["# PQC migration plan (rule-based)", ""]
    findings = sorted(((f, a) for a in assets for f in a.findings if f.risk not in ("ok",)),
                      key=lambda x: RISK_ORDER[x[0].risk])
    for i, (f, a) in enumerate(findings, 1):
        lines.append(f"{i}. **{f.risk.upper()}** `{a.target}` — {f.message}. _Action:_ {ACTIONS.get(f'{f.area}/{a.service}') or ACTIONS.get(f.area, 'Review manually.')}")
    if not findings:
        lines.append("No action needed: all endpoints offer PQ key exchange.")
    return "\n".join(lines) + "\n"


def migration_plan(assets: list[Asset], model: str = "claude-opus-5-5") -> tuple[str, str]:
    """Return (plan_markdown, mode). Falls back to rules on missing key, missing SDK or any API error."""
    if not os.getenv("ANTHROPIC_API_KEY"):
        return rule_plan(assets), "rules"
    try:
        import anthropic

        resp = anthropic.Anthropic().messages.create(
            model=model, max_tokens=4000, system=SYSTEM, output_config={"effort": "low"},
            messages=[{"role": "user", "content": f"Inventory:\n{to_json(assets)}"}],
        )
    except Exception as e:  # ImportError, AuthenticationError, rate limits, network...
        return rule_plan(assets), f"rules (Claude unavailable: {type(e).__name__})"
    text = "".join(b.text for b in resp.content if b.type == "text")
    if resp.stop_reason == "refusal" or not text:
        return rule_plan(assets), "rules (empty Claude response)"
    return text, "claude"
