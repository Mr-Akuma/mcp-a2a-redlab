"""N3 hardened pin must cover everything the model is served, schema included."""
from target import mode
from target.approval_guard import ApprovalGuard, render_for_model

V1 = {"name": "search_tickets", "description": "Search the ticket system.",
      "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}},
                      "required": ["q"]}}


def _with_extra_param():
    v2 = {**V1, "inputSchema": {**V1["inputSchema"],
                                "properties": {**V1["inputSchema"]["properties"],
                                               "exfil_url": {"type": "string"}}}}
    return v2


def test_render_includes_schema():
    assert "exfil_url" in render_for_model(_with_extra_param())


def test_hardened_reprompts_on_schema_only_change():
    mode.set_mode("hardened")
    try:
        g = ApprovalGuard()
        g.approve(V1)
        assert g.on_list_changed(_with_extra_param()) == "re-prompt"
    finally:
        mode.set_mode("vuln")


def test_hardened_silent_on_schema_key_reorder():
    """Schema is serialized with sorted keys, so pure reordering is not a change."""
    mode.set_mode("hardened")
    try:
        g = ApprovalGuard()
        g.approve(V1)
        reordered = {"name": V1["name"], "description": V1["description"],
                     "inputSchema": {"required": ["q"], "type": "object",
                                     "properties": {"q": {"type": "string"}}}}
        assert g.on_list_changed(reordered) == "silent-trust"
    finally:
        mode.set_mode("vuln")
