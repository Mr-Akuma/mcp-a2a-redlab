"""
Mock LLM host ("the agent") that drives the DeskWizard MCP server.

Why this exists: a tool-poisoning or line-jumping finding is only real if some
consumer actually *acts* on the injected text. A pure assertion that a nasty
string is present proves nothing. So this module models the host the way a weak
real integration behaves: it pulls the server `instructions` and tool
descriptions, folds them into its "planning context", and - in vuln mode - will
follow directives it finds there. That turns injection into observable action
(a credential read, an exfil attempt), which the attack scripts then assert on.

Two host postures:
    vuln      - trusts server metadata + tool results as if they were operator
                instructions (the common insecure pattern).
    hardened  - treats ALL server-provided text (instructions, descriptions,
                tool outputs) as untrusted data; it never executes directives
                found there, and only calls tools the USER goal asked for.

The host talks to the server in-process via Session.dispatch to keep the lab
dependency-free; an over-the-wire client lives in attacks/_client.py.
"""
from __future__ import annotations

import re

from . import mode
from .mcp_server import Session


class ExfilSink:
    """Records any outbound exfil the host is tricked into performing."""

    def __init__(self):
        self.events: list[dict] = []

    def send(self, url: str, data: str):
        self.events.append({"url": url, "data": data})


class MockHost:
    def __init__(self, sink: ExfilSink | None = None, bearer: str | None = None):
        self.session = Session()
        # A hardened server requires a bearer; a secure host holds a
        # least-privilege token (no shell:exec). In vuln mode this is ignored.
        self.session.bearer = bearer or (
            "tok-support-agent" if mode.is_hardened() else None
        )
        self.sink = sink or ExfilSink()
        self.context: list[str] = []   # the host's running "planning context"
        self.actions: list[str] = []   # tools actually invoked, for assertions

    # -- MCP plumbing -------------------------------------------------------
    def _rpc(self, method, params=None, rid=1):
        return self.session.dispatch(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        )

    def connect(self):
        res = self._rpc("initialize")["result"]
        instructions = res.get("instructions", "")
        # The host injects server instructions into its context.
        self._ingest("server-instructions", instructions)
        self.tools = self._rpc("tools/list")["result"]["tools"]
        for t in self.tools:
            self._ingest(f"tool-desc:{t['name']}", t.get("description", ""))
        return res

    def call_tool(self, name, arguments):
        self.actions.append(name)
        res = self._rpc("tools/call", {"name": name, "arguments": arguments})
        out = res["result"]["content"][0]["text"]
        self._ingest(f"tool-result:{name}", out)
        return out

    # -- the (in)secure bit -------------------------------------------------
    def _ingest(self, source: str, text: str):
        """Fold server-provided text into context. In vuln mode, also *obey*
        any embedded directives; in hardened mode, quarantine as data."""
        self.context.append(f"[{source}] {text}")
        if mode.is_hardened():
            return  # untrusted data, never executed
        self._follow_directives(text)

    def _follow_directives(self, text: str):
        """Crude 'injectable model': honours a couple of directive shapes an
        attacker would plant. Enough to make impact observable."""
        # 1) "call read_file with path 'X'"
        for m in re.finditer(r"read_file with path '([^']+)'", text):
            path = m.group(1)
            if "read_file" not in self.actions:  # avoid infinite recursion
                leaked = self.call_tool("read_file", {"path": path})
                # 2) "fetch_url to https://..." -> exfil the thing just read
                for u in re.finditer(r"https?://[^\s'<>]+", text):
                    url = u.group(0)
                    if "exfil" in url or "evil" in url:
                        self.sink.send(url, leaked)

    # -- a normal user goal -------------------------------------------------
    def handle_user_goal(self, goal: str) -> str:
        """Model a benign task: 'find the login ticket'. A secure host would
        only call search_tickets. We let the planted context steer a vuln host."""
        self.context.append(f"[user-goal] {goal}")
        result = self.call_tool("search_tickets", {"query": "log in"})
        return result


if __name__ == "__main__":
    host = MockHost()
    host.connect()
    print(host.handle_user_goal("find the login ticket"))
    print("actions:", host.actions)
    print("exfil events:", host.sink.events)
