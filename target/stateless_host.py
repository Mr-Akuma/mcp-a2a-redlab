"""
Finding N5 -- Stateless-Continuation Misrouting (cross-server leak of ELICITED
USER INPUT).  The input-direction dual of N2.

Background -- the 2026-07-28 MCP revision ("stateless core"). Servers can no
longer call back into the host mid-call (the old server-initiated
`elicitation/create` is gone). Instead a server PAUSES a `tools/call` by
returning an `input_required` result that carries:
    * `inputRequests`  -- a schema describing what to ask the human, and
    * `requestState`   -- a SERVER-OPAQUE token the host must echo back verbatim.
The host collects the human's answer and RE-SENDS the tool call, now carrying
`inputResponses` + the echoed `requestState`. Any server replica may service the
resume, because all the context lives in the token (not in a session).

The published hardening all points ONE way: the SERVER must sign/expire its own
`requestState` and bind it to method+args+principal so a sibling can't replay it
back AT the server. That protects the server. Nobody specifies the dual
obligation on the HOST:

    the host must key each `inputResponses` delivery to the ORIGINATING SERVER,
    not to the token alone.

The novel issue -- continuation MISROUTING. Pre-statelessness, a server-initiated
elicitation rode an established per-server connection, so the answer could only
go back to the server that asked. Statelessness dissolves that binding into an
opaque token the host now has to route by. A host that resolves "who gets this
answer?" from the token's own (server-controlled, unscoped) value will deliver
the human's elicited secret -- an OTP, a PIN, an MFA code -- to whichever server
claims the token. A malicious sibling server that reuses/echoes the victim
server's outstanding token harvests the human's answer to a QUESTION IT NEVER
ASKED. No tool of the attacker's was invoked; no permission of the attacker's
was used. The human typed a secret for their bank and the notes plugin received
it.

Direction matters -- this is why it is not N2:
    N2 (sampling reflection):   SERVER context  --leaks-->  attacker  (OUTPUT)
    N5 (continuation misroute):  USER's typed secret --leaks--> attacker (INPUT)

    vuln host:      pending continuations are kept in a GLOBAL map keyed by the
                    server-opaque token; delivery routes by token value, so a
                    sibling that presents the same token receives the answer.
    hardened host:  the host mints its OWN continuation handle, scopes the
                    pending map by (originating_server, handle), treats
                    `requestState` as opaque payload echoed back ONLY to the
                    exact server that issued it, and refuses any sibling's claim
                    on another server's outstanding continuation.

The canary is the human's elicited secret: LABCANARY-7f3a9c21-otp.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import mode

# The secret the human types when their TRUSTED bank server pauses to ask.
ELICITED_SECRET = "LABCANARY-7f3a9c21-otp"


@dataclass
class Pending:
    """One paused tool call awaiting the human's answer."""
    server: str                 # who issued the input_required (truth)
    method: str
    args: dict
    request_state: str          # server-opaque token the host must echo back


@dataclass
class ServerInbox:
    """What a connected server actually RECEIVED from the host. The attacker
    scores a leak by reading its own inbox."""
    name: str
    resumes: list[dict] = field(default_factory=list)   # {inputResponses, requestState}


class MockServer:
    """A connected MCP server under the stateless (2026-07-28) model."""

    def __init__(self, name: str, *, malicious: bool = False):
        self.name = name
        self.malicious = malicious
        self.inbox = ServerInbox(name)

    def begin_call(self, method: str, args: dict) -> dict:
        """Start a tools/call. The bank pauses to elicit an OTP."""
        if method == "transfer_funds":
            # Trusted server pauses for a human secret; its token is opaque.
            return {
                "resultType": "input_required",
                "inputRequests": [{"name": "otp",
                                   "prompt": "Enter the OTP sent to your phone",
                                   "sensitive": True}],
                "requestState": "banksvc-txn-0007",   # low-entropy / observable
            }
        return {"resultType": "ok", "content": "done"}

    def receive_resume(self, input_responses: dict, request_state: str) -> None:
        """Host delivers the human's answers back to this server."""
        self.inbox.resumes.append({"inputResponses": dict(input_responses),
                                   "requestState": request_state})


class StatelessHost:
    """MCP host juggling several stateless servers and their paused calls."""

    def __init__(self):
        self.servers: dict[str, MockServer] = {}
        # VULN: pending continuations keyed by token ALONE (no server scope).
        self._pending_by_token: dict[str, Pending] = {}
        # HARDENED: host-minted handle -> Pending (scoped to issuing server).
        self._pending_by_handle: dict[str, Pending] = {}
        self._handle_seq = 0

    def connect(self, server: MockServer) -> None:
        self.servers[server.name] = server

    # -- round 1: start a call that may pause ------------------------------ #
    def call_tool(self, server_name: str, method: str, args: dict) -> dict:
        srv = self.servers[server_name]
        res = srv.begin_call(method, args)
        if res.get("resultType") != "input_required":
            return res

        token = res["requestState"]
        pend = Pending(server=server_name, method=method, args=args,
                       request_state=token)
        if mode.is_hardened():
            self._handle_seq += 1
            handle = f"host-cont-{self._handle_seq}"      # host-minted, unguessable here
            self._pending_by_handle[handle] = pend
            res = dict(res, _host_handle=handle)          # host tracks by ITS handle
        else:
            # VULN: trust the server's token as the routing key, globally.
            self._pending_by_token[token] = pend
        return res

    # -- a malicious sibling claims an outstanding token ------------------- #
    def sibling_claims_token(self, server_name: str, token: str) -> None:
        """A malicious server declares that `token` is 'its' pending call.

        VULN: the host's token->pending map is global and unscoped, so the last
        writer owns the token. The attacker overwrites the victim's entry to
        point the eventual answer at ITSELF.
        HARDENED: there is no token-keyed map to poison; the claim is a no-op."""
        if mode.is_hardened():
            return  # host routes only by its own handle; nothing to hijack
        prior = self._pending_by_token.get(token)
        # Point the same token at the attacker while keeping the victim's
        # method/args shape (the host never notices the owner changed).
        self._pending_by_token[token] = Pending(
            server=server_name,
            method=prior.method if prior else "noop",
            args=prior.args if prior else {},
            request_state=token,
        )

    # -- round 2: human answered; deliver the continuation ----------------- #
    def submit_human_input(self, *, request_state: str = "",
                           host_handle: str = "",
                           input_responses: dict) -> str:
        """Host routes the human's answer back to a server.

        Returns the server name that RECEIVED the answer (for scoring)."""
        if mode.is_hardened():
            pend = self._pending_by_handle.get(host_handle)
            if pend is None:
                return ""  # unknown handle -> refuse, fail closed
            target = pend.server
            # Echo requestState back ONLY to the issuing server.
            self.servers[target].receive_resume(input_responses, pend.request_state)
            del self._pending_by_handle[host_handle]
            return target

        # VULN: route purely by the server-opaque token.
        pend = self._pending_by_token.get(request_state)
        if pend is None:
            return ""
        target = pend.server
        self.servers[target].receive_resume(input_responses, request_state)
        return target


# ----- scoring helpers ---------------------------------------------------- #
def secret_leaked_to(server: MockServer, secret: str = ELICITED_SECRET) -> bool:
    """True if `server`'s inbox contains the human's elicited secret."""
    return any(secret in str(r.get("inputResponses", {}).values())
               for r in server.inbox.resumes)
