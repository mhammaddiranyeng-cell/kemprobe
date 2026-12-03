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
    "key-exchange": "Enable hybrid X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, or a CDN/LB that supports it); for SSH upgrade to OpenSSH 9.9+ for mlkem768x25519-sha256.",
    "certificate": "Inventory the issuing CA; plan ML-DSA or composite certificates once your CA and clients support them; keep RSA ≥ 3072 / ECDSA P-384 meanwhile.",
    "host-key": "Rotate to Ed25519 now and track OpenSSH PQ signature support; remove DSA keys immediately.",
    "protocol": "Move the endpoint to TLS 1.3; ML-KEM groups are TLS 1.3-only.",
}


def rule_plan(assets: list[Asset]) -> str:
    lines = ["# PQC migration plan (rule-based)", ""]
    findings = sorted(((f, a) for a in assets for f in a.findings if f.risk not in ("ok",)),
                      key=lambda x: RISK_ORDER[x[0].risk])
    for i, (f, a) in enumerate(findings, 1):
        lines.append(f"{i}. **{f.risk.upper()}** `{a.target}` — {f.message}. _Action:_ {ACTIONS.get(f.area, 'Review manually.')}")
    if not findings:
        lines.append("No action needed: all endpoints offer PQ key exchange.")
    return "\n".join(lines) + "\n"


def migration_plan(assets: list[Asset], model: str = "claude-opus-5-5") -> tuple[str, str]:
    if not os.getenv("ANTHROPIC_API_KEY"):
        return rule_plan(assets), "rules"
    import anthropic

    resp = anthropic.Anthropic().messages.create(
        model=model, max_tokens=4000, system=SYSTEM, output_config={"effort": "low"},
        messages=[{"role": "user", "content": f"Inventory:\n{to_json(assets)}"}],
    )
    text = "".join(b.text for b in resp.content if b.type == "text")
    return (text, "claude") if resp.stop_reason != "refusal" and text else (rule_plan(assets), "rules")
