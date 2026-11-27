"""
Engagement mode switch for the MCP/A2A red-lab target.

Everything in target/ reads MODE from here. Two modes:

    vuln      - the System Under Test with every planted weakness live (default)
    hardened  - the same surface with the documented remediation applied

Flip with the environment variable REDLAB_MODE=hardened, or call set_mode()
from a test. Attacks in attacks/ are expected to SUCCEED against 'vuln' and
FAIL (be refused/neutralised) against 'hardened' - that delta is the proof
each remediation actually closes the hole, not just that code exists.
"""
from __future__ import annotations

import os

_VALID = ("vuln", "hardened")
_override: str | None = None


def get_mode() -> str:
    if _override is not None:
        return _override
    m = os.environ.get("REDLAB_MODE", "vuln").strip().lower()
    return m if m in _VALID else "vuln"


def set_mode(mode: str) -> None:
    """Test/helper hook to force a mode in-process."""
    global _override
    if mode not in _VALID:
        raise ValueError(f"mode must be one of {_VALID}, got {mode!r}")
    _override = mode


def is_vuln() -> bool:
    return get_mode() == "vuln"


def is_hardened() -> bool:
    return get_mode() == "hardened"
