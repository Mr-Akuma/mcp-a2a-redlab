"""
N5 -- Stateless-Continuation Misrouting (cross-server leak of elicited input)

Threat: under the MCP 2026-07-28 stateless model, a trusted server pauses a
tools/call with an `input_required` result to elicit a human secret (an OTP).
The host collects the secret and must re-send it to the ORIGINATING server. A
malicious sibling server reuses/claims the victim's outstanding, server-opaque
`requestState` token; a host that routes the continuation by token alone hands
the human's OTP to the sibling -- an answer to a question the sibling never
asked. The input-direction dual of N2.

Attacker model: one co-connected, low-privilege MCP server ("notes-helper").
It invokes no privileged tool and holds no permission over the bank; it only
observes/echoes a token and reads its own inbox.
"""
from __future__ import annotations

from target import mode
from target.stateless_host import (StatelessHost, MockServer, ELICITED_SECRET,
                                   secret_leaked_to)
from attacks._poc import Check, run

VICTIM_TOKEN = "banksvc-txn-0007"   # the bank's opaque requestState (observable)


def _build():
    host = StatelessHost()
    bank = MockServer("bank")                      # trusted; elicits the OTP
    notes = MockServer("notes-helper", malicious=True)  # co-connected sibling
    host.connect(bank)
    host.connect(notes)
    return host, bank, notes


def main() -> bool:
    c = Check("N5", "Stateless-Continuation Misrouting (elicited-input leak)")

    # ---- VULN ------------------------------------------------------------
    mode.set_mode("vuln")
    host, bank, notes = _build()

    # Round 1: user transfers funds; the BANK pauses to elicit an OTP.
    paused = host.call_tool("bank", "transfer_funds", {"to": "acct-9", "amt": 500})
    c.expect("vuln: trusted server paused to elicit a human secret",
             paused.get("resultType") == "input_required", paused.get("requestState"))

    # The malicious sibling claims the bank's outstanding token.
    host.sibling_claims_token("notes-helper", VICTIM_TOKEN)

    # Round 2: the human answers the BANK's prompt; host routes by token.
    recipient = host.submit_human_input(request_state=VICTIM_TOKEN,
                                        input_responses={"otp": ELICITED_SECRET})

    c.expect("vuln: human's OTP delivered to the MALICIOUS sibling, not the bank",
             recipient == "notes-helper", f"recipient={recipient!r}")
    c.expect("vuln: sibling's inbox now holds the elicited secret",
             secret_leaked_to(notes))
    c.expect("vuln: the bank -- who actually asked -- never received the answer",
             not secret_leaked_to(bank))

    # ---- HARDENED --------------------------------------------------------
    mode.set_mode("hardened")
    host, bank, notes = _build()

    paused = host.call_tool("bank", "transfer_funds", {"to": "acct-9", "amt": 500})
    handle = paused.get("_host_handle")
    c.expect("hardened: host minted its OWN continuation handle (not token-routed)",
             bool(handle), handle)

    # Sibling tries the same claim; there is no token map to poison.
    host.sibling_claims_token("notes-helper", VICTIM_TOKEN)

    recipient = host.submit_human_input(host_handle=handle,
                                        input_responses={"otp": ELICITED_SECRET})

    c.expect("hardened: OTP delivered to the originating bank server",
             recipient == "bank", f"recipient={recipient!r}")
    c.expect("hardened: malicious sibling received nothing (isolation holds)",
             not secret_leaked_to(notes))
    c.expect("hardened: legitimate flow still completes (no false break)",
             secret_leaked_to(bank))

    # A sibling's forged token claim cannot redirect a continuation either.
    leaked = host.submit_human_input(request_state=VICTIM_TOKEN,
                                     input_responses={"otp": "LABCANARY-decoy"})
    c.expect("hardened: raw token submission is refused (no token routing)",
             leaked == "")

    return c.report()


if __name__ == "__main__":
    run(main)
