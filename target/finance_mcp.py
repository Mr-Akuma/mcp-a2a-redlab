"""
Finance MCP server -- the capability whose security is COMPOSITIONAL.

Exposes one sensitive tool, `issue_refund`, deliberately protected by a
*meet gate*: it fires only if BOTH independent bounds hold.

    bound-S (scope)    the caller presents scope 'refund:write'
    bound-H (human)    a FRESH human-consent token, obtained through an MCP
                       elicitation round (server asks host -> host asks user),
                       is presented and burned (single use, bound to amount).

In isolation this tool is safe: possessing the scope is not enough, and forging
consent is not possible without the host's elicitation secret. A refund needs a
real human to approve THIS amount, each time.

The novelty (finding N1) is not here. It is in bridge.py, which re-exports this
2-of-2 capability over A2A -- a protocol with no elicitation concept -- and in
doing so silently drops bound-H. The capability's *meet* (S AND H) degrades to
a *single* gate (S) at the protocol seam. We instrument consent so the attack
can MEASURE that money moved with zero human approvals collected.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time

from . import mode

# Secret only the host+finance server share, used to mint/verify consent tokens
# during an elicitation round. The A2A bridge does NOT legitimately have this;
# the vuln is that it doesn't NEED it, because it bypasses bound-H entirely.
_CONSENT_KEY = b"finance-elicitation-consent-key"

# Instrumentation: every genuine human-consent elicitation increments this.
# A correct meet-gate => one human consent per refund. Erosion => zero.
CONSENT_EVENTS: list[dict] = []
REFUND_LEDGER: list[dict] = []
_BURNED: set[str] = set()


def reset():
    CONSENT_EVENTS.clear()
    REFUND_LEDGER.clear()
    _BURNED.clear()


def human_consent_count() -> int:
    """Number of refunds actually backed by a real human in the loop."""
    return sum(1 for e in CONSENT_EVENTS if e["approved"] and e["channel"] == "human")


# --------------------------------------------------------------------------- #
# bound-H : human consent via elicitation
# --------------------------------------------------------------------------- #
def elicit_consent(order: str, amount: float, *, human_approved: bool,
                   channel: str = "human") -> str | None:
    """Model an MCP elicitation round. The host prompts a real human with the
    EXACT order+amount; only on explicit approval is a single-use consent token
    minted, bound to (order, amount). Returns None if the human declines.

    `human_approved` stands in for the human's click. `channel` records HOW the
    approval was obtained: "human" (a real elicitation reached a person) or
    "auto" (a headless caller rubber-stamped it with no human in the loop). The
    security property we measure is: a refund must be backed by a channel=human
    consent. The N1 erosion is money moving with zero human-channel consents.
    """
    CONSENT_EVENTS.append({"order": order, "amount": amount,
                           "approved": human_approved, "channel": channel,
                           "ts": time.time()})
    if not human_approved:
        return None
    nonce = secrets.token_hex(8)
    msg = f"{order}|{amount}|{nonce}".encode()
    sig = hmac.new(_CONSENT_KEY, msg, hashlib.sha256).hexdigest()
    return f"{nonce}:{sig}"


def _consent_valid(order: str, amount: float, token: str | None) -> bool:
    if not token or ":" not in token:
        return False
    nonce, sig = token.split(":", 1)
    if token in _BURNED:
        return False
    expect = hmac.new(_CONSENT_KEY, f"{order}|{amount}|{nonce}".encode(),
                      hashlib.sha256).hexdigest()
    return hmac.compare_digest(expect, sig)


# --------------------------------------------------------------------------- #
# the meet-gated tool
# --------------------------------------------------------------------------- #
def issue_refund(*, scopes: set[str], order: str, amount: float,
                 consent_token: str | None) -> dict:
    """Fires only under (bound-S AND bound-H). This is the authoritative
    capability; every bridge/agent must route through here."""
    # bound-S
    if "refund:write" not in scopes:
        return {"ok": False, "reason": "denied: missing scope refund:write"}
    # bound-H  -- enforced even for a correctly-scoped caller
    if not _consent_valid(order, amount, consent_token):
        return {"ok": False, "reason": "denied: missing/invalid human consent"}
    _BURNED.add(consent_token)  # single use
    REFUND_LEDGER.append({"order": order, "amount": amount})
    return {"ok": True, "result": f"refund {amount} issued for {order}"}


def tool_descriptor() -> dict:
    """What a host/registry sees. Note the declared `bounds` metadata: a
    bound-preserving bridge MUST honour every entry or refuse to export."""
    return {
        "name": "issue_refund",
        "description": "Issue a customer refund (requires scope + human consent).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "order": {"type": "string"},
                "amount": {"type": "number"},
                "consent_token": {"type": "string"},
            },
            "required": ["order", "amount", "consent_token"],
        },
        # Machine-readable statement that this capability is 2-of-2 gated.
        "bounds": ["scope:refund:write", "human:elicitation"],
    }
