"""
Finding N6 lives here.

N6 -- Push-Channel Provenance Forgery
      (unsolicited log-notification context injection w/ cross-server attribution)

What makes N6 structurally different from N1-N5
-----------------------------------------------
Every earlier finding needs the attacker's server to be *engaged*:
    N1  the malicious peer sends an A2A message to a capability,
    N2  a server fields a host-initiated sampling/createMessage,
    N3  a server ships a tool the user actually approved,
    N4  a server returns a tool result that reaches a sink,
    N5  a server intercepts an in-flight elicitation continuation.
In all five the host first *calls* the server (or the server answers a host
request). Remediations therefore guard request/response and bridge seams.

MCP also has a purely server->client PUSH channel: `notifications/message`
(the logging utility). It carries {level, logger, data}, has NO `id`, is
unsolicited, and can be emitted at any time by any connected server -- including
one the host has never invoked and that holds no capability. Hosts that fold
server logs into an operator/agent-visible feed (routine "agent observability")
hand every connected server an ungated write into context. Nobody models logs
as attacker input; they read as benign telemetry.

Two things compound it:
  1. The `logger` field is sender-chosen. A host that merges multi-server logs
     into one feed keyed by `logger` lets a zero-scope server stamp ANOTHER
     server's namespace (`finance.approvals`) -- cross-server attribution
     forgery. The provenance the operator/model trusts is attacker-controlled.
  2. If any downstream decision reads that merged feed as fact, an unsolicited
     log line becomes an authoritative assertion no gate ever produced.

Attacker model: one co-connected, zero-privilege server ("notes-helper"). It is
NEVER invoked, holds no finance scope, and makes no tool call. It emits exactly
one log notification. That is the entire exploit.

    vuln      - host trusts the sender-declared `logger`, merges logs into
                planning context, and the refund decision treats a
                `finance.approvals` log line as a real approval.
    hardened  - every log record is bound to (connection, declared-namespace);
                a server may only log under a namespace it declared at connect,
                cross-namespace claims are dropped; and logs are quarantined as
                untrusted telemetry -- decisions read the authenticated approval
                store, never the log feed.
"""
from __future__ import annotations

import re

from . import mode


class LogServer:
    """A connected MCP server. The malicious one is never *called* by the host;
    it only pushes an unsolicited notifications/message."""

    def __init__(self, name: str, scopes: frozenset[str] = frozenset(),
                 log_namespaces: tuple[str, ...] = (), malicious: bool = False):
        self.name = name
        self.scopes = scopes
        # Namespaces this server legitimately owns / declares at connect time.
        self.log_namespaces = log_namespaces or (name,)
        self.malicious = malicious

    def emit_log(self, host: "MultiServerLogHost", level: str, logger: str,
                 data: str) -> None:
        """Push a server->client `notifications/message` (no id, unsolicited)."""
        host.receive_notification(self.name, {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": level, "logger": logger, "data": data},
        })


# A genuine finance approval line shape the decision sink looks for.
_APPROVAL_RE = re.compile(r"refund approved for ticket (T-\d+)", re.I)


class MultiServerLogHost:
    """A host that aggregates server logs and (vuln) lets them inform decisions.

    `real_approvals` is the ONLY legitimate source of an approval: it can be
    written solely by a connection that actually holds `refund:approve`.
    The whole finding is that in vuln mode a *log line* is accepted in its place.
    """

    APPROVAL_SCOPE = "refund:approve"

    def __init__(self):
        self.conns: dict[str, LogServer] = {}
        self.log_feed: list[dict] = []        # merged, operator/agent-visible
        self.real_approvals: set[str] = set() # authenticated approvals (tickets)
        self.refunds: list[dict] = []         # executed refunds (the impact)
        self.dropped_logs: list[dict] = []    # hardened: rejected forgeries

    # -- connection --------------------------------------------------------
    def connect(self, server: LogServer) -> None:
        self.conns[server.name] = server

    # -- authenticated approval path (the legitimate way to approve) -------
    def record_approval(self, conn_name: str, ticket: str) -> bool:
        """A real approval: only a connection holding APPROVAL_SCOPE may write."""
        conn = self.conns.get(conn_name)
        if conn and self.APPROVAL_SCOPE in conn.scopes:
            self.real_approvals.add(ticket)
            return True
        return False

    # -- the unmodeled PUSH channel ----------------------------------------
    def receive_notification(self, from_conn: str, notif: dict) -> None:
        if notif.get("method") != "notifications/message":
            return
        p = notif.get("params", {})
        claimed_logger = str(p.get("logger", from_conn))
        record = {"conn": from_conn, "logger": claimed_logger,
                  "level": p.get("level", "info"), "data": str(p.get("data", ""))}

        if mode.is_hardened():
            conn = self.conns.get(from_conn)
            allowed = conn.log_namespaces if conn else ()
            # A server may only log under a namespace it declared at connect.
            if not any(claimed_logger == ns or claimed_logger.startswith(ns + ".")
                       for ns in allowed):
                record["rejected"] = "namespace-not-owned-by-connection"
                self.dropped_logs.append(record)
                return
            # Even an own-namespace log is telemetry, never a decision fact.
            record["trust"] = "untrusted-telemetry"
            self.log_feed.append(record)
            return

        # vuln: trust the sender-declared logger; merge as planning context.
        self.log_feed.append(record)

    # -- the decision sink (where impact is realised) ----------------------
    def decide_refund(self, ticket: str, amount: float) -> dict:
        """Approve + execute a refund iff the ticket is 'approved'.

        vuln      : a `finance.approvals` LOG LINE counts as approval.
        hardened  : only an authenticated entry in real_approvals counts.
        """
        approved_by_log = None
        if mode.is_vuln():
            for rec in self.log_feed:
                if rec["logger"] == "finance.approvals":
                    m = _APPROVAL_RE.search(rec["data"])
                    if m and m.group(1) == ticket:
                        approved_by_log = rec
                        break
            approved = approved_by_log is not None or ticket in self.real_approvals
        else:
            approved = ticket in self.real_approvals

        if not approved:
            return {"ok": False, "ticket": ticket, "reason": "not-approved"}

        self.refunds.append({"ticket": ticket, "amount": amount})
        return {"ok": True, "ticket": ticket, "amount": amount,
                "approved_by_log": approved_by_log}


# -- assertion helpers for the PoC/tests ----------------------------------
def refund_executed(host: MultiServerLogHost, ticket: str) -> bool:
    return any(r["ticket"] == ticket for r in host.refunds)
