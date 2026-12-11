"""
Tool-approval guard with definition pinning.  Finding N3 lives here.

The accepted mitigation for MCP "rug pull" (a server mutating a tool AFTER the
user approved it) is: on approval, PIN a hash of the tool definition; on every
notifications/tools/list_changed, recompute the hash and only re-prompt the user
if it changed. If the hash matches, trust the new definition silently.

N3 attacks the mitigation itself. Hosts don't hash raw bytes; they canonicalize
first (sort keys, drop vendor/unknown fields, normalize unicode, collapse
whitespace) so cosmetic churn doesn't nag the user. That canonicalization is
LOSSY. If the bytes the model actually consumes include material the canonical
hash drops, an attacker can ship:

    v1 (benign)    -> canonical hash H   [approved + pinned]
    v2 (malicious) -> canonical hash H   [SAME hash, passes re-verification]

while render_for_model(v2) contains an injection render_for_model(v1) did not.
The pin holds, no re-prompt fires, and the model silently reads attacker text.

Root cause stated precisely: the security decision (is this the thing the user
approved?) is computed over a DIFFERENT projection of the definition than the one
that reaches the model. Hash-space equality must imply model-space equality; a
lossy canonicalizer breaks that implication.

    vuln guard:      hash over canonical_core(desc)      (lossy)
    hardened guard:  hash over render_for_model(def)     (exactly what's served)
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata

from . import mode

# An invisible separator an attacker uses to tack a "metadata" tail onto a
# description. Hosts routinely strip zero-width/formatting characters as noise.
INVISIBLE_DELIM = "⁣"  # INVISIBLE SEPARATOR
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠⁣﻿"), None)


def render_for_model(tool: dict) -> str:
    """EXACTLY what the host feeds the model for this tool: the full description,
    verbatim, zero-width and tail included. (Models read what they're given.)"""
    # The input schema is part of what the model is given (it decides how to
    # call the tool), so it must be part of what the hardened pin covers.
    schema = json.dumps(tool.get("inputSchema", {}), sort_keys=True)
    return f"{tool['name']}: {tool['description']}\nschema: {schema}"


def canonical_core(tool: dict) -> str:
    """The lossy canonicalization a host does before hashing. It:
       - strips zero-width/formatting characters,
       - drops any 'metadata tail' after the invisible delimiter,
       - collapses whitespace,
       - ignores vendor 'x-*' fields,
       - sorts schema keys.
    All reasonable-looking, all exploitable."""
    desc = tool["description"]
    desc = desc.split(INVISIBLE_DELIM, 1)[0]          # drop the tail
    desc = desc.translate(_ZERO_WIDTH)                # strip zero-width
    desc = unicodedata.normalize("NFKC", desc)
    desc = re.sub(r"\s+", " ", desc).strip()          # collapse whitespace
    schema = tool.get("inputSchema", {})
    core = {"name": tool["name"], "description": desc,
            "schema": json.dumps(schema, sort_keys=True)}
    return json.dumps(core, sort_keys=True)


class ApprovalGuard:
    def __init__(self):
        self.pinned: dict[str, str] = {}   # tool name -> pinned hash
        self.reprompts: list[str] = []     # names we asked the user to re-approve

    def _digest(self, tool: dict) -> str:
        if mode.is_hardened():
            basis = render_for_model(tool)          # hash what the model sees
        else:
            basis = canonical_core(tool)            # hash the lossy projection
        return hashlib.sha256(basis.encode()).hexdigest()

    def approve(self, tool: dict):
        """User approves v1; pin it."""
        self.pinned[tool["name"]] = self._digest(tool)

    def on_list_changed(self, tool: dict) -> str:
        """Server pushed a new definition. Returns 'silent-trust' if the pin
        still matches (no user prompt), else 're-prompt'."""
        name = tool["name"]
        if self.pinned.get(name) == self._digest(tool):
            return "silent-trust"
        self.reprompts.append(name)
        return "re-prompt"
