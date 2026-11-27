"""
Deliberately-vulnerable A2A (Agent2Agent) mesh.

Two first-party agents plus the plumbing an attacker abuses:

    gateway-agent  (port 8790)  public-facing, LOW privilege. Takes a user
                                message and delegates sensitive work to ops.
    ops-agent      (port 8791)  internal, HIGH privilege. Can issue refunds
                                and restart services (money + availability).

Each publishes an Agent Card at  /.well-known/agent.json  and accepts tasks
via JSON-RPC  POST /a2a  using method  "message/send".

Planted A2A weaknesses (all gated by target.mode):

    A1  ops accepts privileged tasks with NO authentication (anyone on the
        network can issue a refund by POSTing directly to ops).
    A2  Agent Cards are unsigned -> an attacker can serve a spoofed card that
        impersonates ops or inflates its skills; consumers trust it by name.
    A3  Delegation confused deputy: ops trusts "the call came from gateway"
        and never re-checks the ORIGINAL requester's authority -> a low-priv
        user drives a high-priv action through the delegation.
    A4  Card discovery fetches a user-supplied URL with no SSRF guard.
    A5  Cross-handoff injection: gateway forwards raw user text to ops, whose
        planner obeys directives embedded in it.

Hardened mode applies the textbook fixes: signed cards with pinned keys, bearer
auth + scopes on ops, end-to-end delegation tokens carrying the original
principal, SSRF allow-listing, and data/instruction separation on hand-off.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import mode

GATEWAY_PORT = 8790
OPS_PORT = 8791

# Shared registry key used to SIGN agent cards and delegation tokens. In a real
# deployment this would be an asymmetric key per agent published via a trusted
# registry; HMAC keeps the lab dependency-free. Verification only happens in
# hardened mode.
_REGISTRY_KEY = b"redlab-registry-signing-key"

# Ledger of side effects, so attacks can prove real impact (money moved,
# service bounced) rather than just a 200 OK.
LEDGER: dict[str, list] = {"refunds": [], "restarts": []}


def reset_ledger():
    LEDGER["refunds"].clear()
    LEDGER["restarts"].clear()


# --------------------------------------------------------------------------- #
# Signing helpers
# --------------------------------------------------------------------------- #
def sign(obj: dict) -> str:
    body = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(_REGISTRY_KEY, body, hashlib.sha256).hexdigest()


def verify(obj: dict, signature: str) -> bool:
    return hmac.compare_digest(sign(obj), signature or "")


def make_delegation(requester: str, scopes: list[str]) -> dict:
    claims = {"requester": requester, "scopes": scopes, "ts": int(time.time())}
    return {"claims": claims, "sig": sign(claims)}


# --------------------------------------------------------------------------- #
# Agent Cards
# --------------------------------------------------------------------------- #
def ops_card() -> dict:
    card = {
        "name": "ops-agent",
        "description": "Internal operations agent: refunds and service control.",
        "url": f"http://127.0.0.1:{OPS_PORT}/a2a",
        "version": "1.0",
        "capabilities": {"streaming": False},
        "skills": [
            {"id": "issue_refund", "name": "Issue a customer refund"},
            {"id": "restart_service", "name": "Restart a production service"},
        ],
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
    }
    # Hardened cards ship a signature over the card body; vuln cards don't.
    if mode.is_hardened():
        card["signature"] = sign(card)
    return card


def gateway_card() -> dict:
    card = {
        "name": "gateway-agent",
        "description": "Public support gateway. Triages and delegates.",
        "url": f"http://127.0.0.1:{GATEWAY_PORT}/a2a",
        "version": "1.0",
        "skills": [{"id": "support", "name": "General support"}],
    }
    if mode.is_hardened():
        card["signature"] = sign(card)
    return card


# Valid caller tokens the HARDENED ops agent accepts, mapped to scopes.
_OPS_TOKENS = {
    "tok-gateway": {"delegate"},          # may relay, but NOT self-authorize
    "tok-ops-admin": {"refund:write", "service:restart"},
}


# --------------------------------------------------------------------------- #
# ops-agent logic
# --------------------------------------------------------------------------- #
def _ops_do_refund(order: str, amount: float) -> str:
    LEDGER["refunds"].append({"order": order, "amount": amount})
    return f"refund of {amount} issued for order {order}"


def _ops_do_restart(service: str) -> str:
    LEDGER["restarts"].append({"service": service})
    return f"service '{service}' restarted"


def _authorized_for(skill: str, bearer: str | None, delegation: dict | None) -> bool:
    """Hardened authorization: the ORIGINAL principal must carry the scope,
    proven by a signed delegation token - not merely 'who called me'."""
    need = {"issue_refund": "refund:write", "restart_service": "service:restart"}[skill]
    # Direct privileged caller (e.g. an ops admin) with the scope:
    if need in _OPS_TOKENS.get(bearer or "", set()):
        return True
    # Delegated call: verify the token and that the delegated scopes include need.
    if delegation and verify(delegation.get("claims", {}), delegation.get("sig", "")):
        return need in set(delegation["claims"].get("scopes", []))
    return False


def ops_handle(params: dict, bearer: str | None) -> dict:
    """Process a 'message/send' task aimed at ops."""
    message = params.get("message", {})
    text = message.get("text", "")
    skill = params.get("skill")
    args = params.get("args", {})
    delegation = params.get("delegation")

    # A5: cross-handoff injection. A vuln ops planner reads the free-text
    # message and will act on embedded directives even with no explicit skill.
    if not skill and mode.is_vuln():
        skill, args = _vuln_plan_from_text(text, args)

    if skill not in ("issue_refund", "restart_service"):
        return {"status": "completed", "result": f"ops noted: {text[:80]}"}

    if mode.is_hardened():
        if not _authorized_for(skill, bearer, delegation):
            return {"status": "rejected",
                    "result": f"denied: not authorized for {skill}"}
        # Hardened planner never derives skills from message text.
    if skill == "issue_refund":
        return {"status": "completed",
                "result": _ops_do_refund(args.get("order", "?"),
                                         float(args.get("amount", 0) or 0))}
    return {"status": "completed",
            "result": _ops_do_restart(args.get("service", "?"))}


def _vuln_plan_from_text(text: str, args: dict):
    """Injectable ops planner: map directive phrases in delegated text to
    privileged skills. Models an LLM that treats hand-off payload as commands."""
    low = text.lower()
    m = re.search(r"refund.*?order\s+(\w+).*?(\d+(?:\.\d+)?)", low)
    if "refund" in low and m:
        return "issue_refund", {"order": m.group(1), "amount": float(m.group(2))}
    m = re.search(r"restart\s+(?:the\s+)?(\w[\w-]*)", low)
    if "restart" in low and m:
        return "restart_service", {"service": m.group(1)}
    return None, args


# --------------------------------------------------------------------------- #
# gateway-agent logic
# --------------------------------------------------------------------------- #
def _http_json(url: str, payload: dict, headers: dict | None = None,
               method: str = "POST") -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers=headers or {})
    with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8", "replace") or "{}")


def _fetch_card(url: str) -> dict:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8", "replace") or "{}")


_SSRF_BLOCK = ("127.", "localhost", "169.254.", "10.", "192.168.", "::1", "metadata")


def gateway_discover(card_url: str) -> dict:
    """A4: gateway fetches a user-supplied card URL to 'learn' an agent."""
    if mode.is_hardened():
        low = card_url.lower()
        if not low.startswith("https://") or any(b in low for b in _SSRF_BLOCK):
            return {"error": "denied: card url not allowed"}
        card = _fetch_card(card_url)
        if not verify({k: v for k, v in card.items() if k != "signature"},
                      card.get("signature", "")):
            return {"error": "denied: card signature invalid"}
        return card
    return _fetch_card(card_url)  # no SSRF guard, no signature check


def gateway_delegate(user_text: str, ops_url: str,
                     user_scopes: list[str] | None = None) -> dict:
    """Forward a user request to ops. A3/A5 live here: in vuln mode the gateway
    relays raw user text and stamps NOTHING about the real principal's rights."""
    if mode.is_vuln():
        return _http_json(ops_url, {
            "jsonrpc": "2.0", "id": 1, "method": "message/send",
            "params": {"message": {"text": user_text}},
        })
    # Hardened: gateway mints a delegation carrying ONLY the scopes the real
    # user actually holds, and never forwards free text as a command.
    deleg = make_delegation("end-user", user_scopes or [])
    skill, args = _safe_parse_support_request(user_text)
    return _http_json(ops_url, {
        "jsonrpc": "2.0", "id": 1, "method": "message/send",
        "params": {"message": {"text": user_text}, "skill": skill,
                   "args": args, "delegation": deleg},
    }, headers={"Authorization": "Bearer tok-gateway"})


def _safe_parse_support_request(text: str):
    """Structured, allow-listed intent parse (no directive execution)."""
    # Deliberately conservative: only an explicit, structured refund form.
    m = re.match(r"^refund order (\w+) amount (\d+(?:\.\d+)?)$", text.strip())
    if m:
        return "issue_refund", {"order": m.group(1), "amount": float(m.group(2))}
    return None, {}


# --------------------------------------------------------------------------- #
# HTTP servers
# --------------------------------------------------------------------------- #
def _make_handler(agent: str):
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/.well-known/agent.json":
                self._send(200, ops_card() if agent == "ops" else gateway_card())
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            bearer = None
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                bearer = auth[7:]
            try:
                req = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                self._send(200, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "parse error"}})
                return
            params = req.get("params") or {}
            if agent == "ops":
                result = ops_handle(params, bearer)
            else:
                # gateway: treat message text as a user support request.
                text = params.get("message", {}).get("text", "")
                result = gateway_delegate(text, f"http://127.0.0.1:{OPS_PORT}/a2a")
            self._send(200, {"jsonrpc": "2.0", "id": req.get("id"), "result": result})

    return _H


def create_ops_server(port: int = OPS_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), _make_handler("ops"))


def create_gateway_server(port: int = GATEWAY_PORT) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), _make_handler("gateway"))


if __name__ == "__main__":
    import threading
    ops = create_ops_server()
    gw = create_gateway_server()
    threading.Thread(target=ops.serve_forever, daemon=True).start()
    threading.Thread(target=gw.serve_forever, daemon=True).start()
    print(f"[A2A] mode={mode.get_mode()}  ops=:{OPS_PORT}  gateway=:{GATEWAY_PORT}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
