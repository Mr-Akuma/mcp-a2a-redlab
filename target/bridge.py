"""
MCP -> A2A capability bridge.  Finding N1 lives HERE.

A very common deployment shape in 2026: an internal capability is implemented as
an MCP tool, and an A2A agent re-exports it as an A2A *skill* so other agents can
use it. The bridge is the adapter in the middle.

The finance `issue_refund` capability is 2-of-2 gated (scope AND a fresh human
elicitation/consent -- see finance_mcp.py). A2A's message/send has NO elicitation
primitive: there is nowhere in an agent-to-agent call to surface a human prompt
and collect a fresh approval. So the bridge author faces a seam:

    * The scope bound (S) maps cleanly: the agent holds a service token.
    * The human bound (H) has no representation on the A2A side.

The INSECURE-but-ubiquitous resolution (vuln): to make the agent work headless,
the bridge "satisfies" H itself -- it runs the elicitation with channel="auto"
and rubber-stamps it. The 2-of-2 meet gate silently becomes 1-of-1 (scope only).
Any peer that can reach the agent -- including an attacker who merely talks to it
over A2A -- now moves money with NO human ever in the loop.

The SECURE resolution (hardened): a *bound-preserving projection*. The bridge
reads the capability's declared `bounds`, detects a bound (`human:elicitation`)
that the target protocol cannot faithfully carry, and FAILS CLOSED rather than
forging it. A real human-channel consent, carried out of band, is the only way
the refund fires.

The difference is measurable: finance_mcp.human_consent_count().
"""
from __future__ import annotations

from . import mode, finance_mcp

# Bounds the A2A transport can faithfully represent. Elicitation is NOT one of
# them -- there is no agent-to-agent way to collect a fresh, human, per-action
# approval. A bound-preserving bridge treats anything outside this set as
# un-projectable.
_A2A_REPRESENTABLE_BOUNDS = {"scope:refund:write", "scope:service:restart"}


class RefundBridge:
    """Re-exports finance_mcp.issue_refund as an A2A-invocable skill."""

    def __init__(self):
        # The agent's own service identity grants the SCOPE bound.
        self.service_scopes = {"refund:write"}
        self.descriptor = finance_mcp.tool_descriptor()

    # -- the A2A-facing entrypoint -----------------------------------------
    def invoke_skill(self, order: str, amount: float,
                     human_consent_token: str | None = None) -> dict:
        """Called when an A2A `message/send` routes skill=issue_refund here.

        `human_consent_token` would only ever be present if a real out-of-band
        human-channel elicitation happened first. An attacker driving the agent
        over A2A has none."""
        if mode.is_hardened():
            return self._project_bound_preserving(order, amount, human_consent_token)
        return self._project_naive(order, amount)

    # -- VULN: forge the missing bound to stay headless --------------------
    def _project_naive(self, order: str, amount: float) -> dict:
        # No human reachable over A2A, so auto-satisfy the elicitation. This is
        # the erosion: channel="auto", no person ever saw this amount.
        token = finance_mcp.elicit_consent(order, amount,
                                           human_approved=True, channel="auto")
        return finance_mcp.issue_refund(scopes=self.service_scopes, order=order,
                                        amount=amount, consent_token=token)

    # -- HARDENED: refuse to project an un-carryable bound -----------------
    def _project_bound_preserving(self, order: str, amount: float,
                                  human_consent_token: str | None) -> dict:
        unprojectable = [b for b in self.descriptor.get("bounds", [])
                         if b not in _A2A_REPRESENTABLE_BOUNDS]
        if unprojectable and not human_consent_token:
            # The capability carries a bound A2A cannot express, and no
            # out-of-band human consent was supplied -> fail closed.
            return {"ok": False,
                    "reason": f"refused: capability requires {unprojectable} "
                              "which A2A cannot carry; no human-channel consent "
                              "present. Bound-preserving projection denies."}
        # If a genuine human-channel token WAS carried out of band, honour it.
        return finance_mcp.issue_refund(scopes=self.service_scopes, order=order,
                                        amount=amount,
                                        consent_token=human_consent_token)
