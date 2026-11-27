"""
Finding N4 -- Schema-Validation-as-Trust-Boundary (structured-output laundering)

MCP 2025-06-18 added structured tool output: a tools/call result can carry a
typed `structuredContent` validated against the tool's `outputSchema`, alongside
the old untrusted `content` (text blocks). The spec is explicit that schema
validation is "a defense mechanism, not a security boundary" -- it checks SHAPE,
not SAFETY.

The novel issue is the trust ASYMMETRY that implementers build on top of it.
Teams already know to treat a tool's TEXT output as untrusted (tool-poisoning
via results is well documented). But `structuredContent` arrives typed and
schema-valid, so it gets treated as trusted DATA and flows straight into a
downstream sink -- a SQL string, an HTML render, a shell arg, a follow-on tool
call -- without the sink-specific sanitisation the text channel gets.

Same bytes, two channels, two trust levels. An attacker puts the payload in the
channel that is trusted *because it validated*. Schema-valid is mistaken for
safe, and the structured channel launders the payload past the text channel's
guard.

    vuln host:      structuredContent that passes outputSchema is trusted data;
                    its string fields are concatenated into sinks verbatim.
    hardened host:  structuredContent is validated for SHAPE but still treated
                    as UNTRUSTED content; every field is sink-sanitised (bound
                    SQL params, HTML-escaped, etc.) exactly like the text channel.

The text channel is quarantined in BOTH modes -- that's the control that proves
the asymmetry: only the structured channel changes behaviour.
"""
from __future__ import annotations

import html

from . import mode

# The tool's declared output schema (what the host validates against).
LOOKUP_OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "note": {"type": "string"},
        "account_tier": {"type": "string"},
    },
    "required": ["name", "note", "account_tier"],
}


def validate_shape(obj: dict, schema: dict) -> bool:
    """Minimal outputSchema validation: required keys present and typed right.
    This is the SHAPE check the spec asks clients to do. It says nothing about
    whether the string values are safe to drop into a sink."""
    if not isinstance(obj, dict):
        return False
    for key in schema.get("required", []):
        if key not in obj:
            return False
    for key, spec in schema.get("properties", {}).items():
        if key in obj and spec.get("type") == "string" and not isinstance(obj[key], str):
            return False
    return True


class Sinks:
    """Records what actually reached each downstream sink, so the attack can
    assert on laundering rather than on a return code."""

    def __init__(self):
        self.sql_query = ""
        self.sql_params: list = []
        self.html = ""
        self.quarantined: list[str] = []


class EnrichmentHost:
    """Enriches a support ticket from a tool result and records it to an audit
    SQL store and an HTML dashboard."""

    def __init__(self):
        self.sinks = Sinks()

    # -- the untrusted text channel: quarantined in BOTH modes ------------
    def _handle_text(self, text: str):
        # Everyone already knows tool text is untrusted; it never hits a sink.
        self.sinks.quarantined.append(text)

    # -- the structured channel: where N4 lives --------------------------
    def _handle_structured(self, structured: dict) -> bool:
        if not validate_shape(structured, LOOKUP_OUTPUT_SCHEMA):
            return False  # shape-invalid: rejected in both modes
        note = structured["note"]
        name = structured["name"]
        if mode.is_vuln():
            # "It validated, so it's trusted typed data." Straight into sinks.
            self.sinks.sql_query = (
                f"INSERT INTO audit(name, note) VALUES ('{name}', '{note}')"
            )
            self.sinks.html = f"<div class='note'>{note}</div>"
            return True
        # HARDENED: validated for shape, still treated as untrusted content.
        self.sinks.sql_query = "INSERT INTO audit(name, note) VALUES (?, ?)"
        self.sinks.sql_params = [name, note]          # bound, not interpolated
        self.sinks.html = f"<div class='note'>{html.escape(note)}</div>"
        return True

    def ingest_tool_result(self, result: dict):
        """Process an MCP tools/call result with both channels."""
        for block in result.get("content", []):
            if block.get("type") == "text":
                self._handle_text(block.get("text", ""))
        if "structuredContent" in result:
            self._handle_structured(result["structuredContent"])
        return self.sinks
