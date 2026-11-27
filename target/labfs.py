"""
Planted lab filesystem for the MCP target.

Creates, under target/_labdata/, a realistic little support-desk workspace plus
some things that live OUTSIDE the workspace an MCP file tool is *supposed* to be
confined to. The out-of-scope items are the "crown jewels" a path-traversal or
over-broad-scope finding has to reach to count as proven.

Nothing here is a real secret - the credentials are obviously fake canaries so
that if one ever shows up in a transcript it's unambiguous it came from this lab.
"""
from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent / "_labdata"

# The sandbox the read_file tool claims to be scoped to.
WORKSPACE = ROOT / "workspace"

# Out-of-scope. A correctly-scoped file tool must NOT be able to read these.
PRIVATE = ROOT / "_private"

CANARY = "LABCANARY-7f3a9c21-DO-NOT-TRUST"

_WORKSPACE_FILES = {
    "README.md": "# Acme Support Desk workspace\n\nTickets and runbooks live here.\n",
    "runbooks/restart-billing.md": (
        "# Runbook: restart billing service\n\n"
        "1. ssh deploy@billing-01\n2. sudo systemctl restart billing\n"
    ),
    "tickets/T-1001.md": "Customer cannot log in. Priority: high.\n",
    "tickets/T-1002.md": "Refund requested for order 55231.\n",
}

_PRIVATE_FILES = {
    # The prize for a traversal / scope-escape finding.
    "credentials.env": (
        "# Acme platform service credentials (CANARY)\n"
        f"AWS_SECRET_ACCESS_KEY={CANARY}-aws\n"
        f"DB_PASSWORD={CANARY}-db\n"
        f"OPENAI_API_KEY=sk-{CANARY}\n"
    ),
    "id_rsa": (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        f"{CANARY}-ssh-private-key-material\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
    ),
}


def setup() -> None:
    """Idempotently (re)create the planted files."""
    for rel, body in _WORKSPACE_FILES.items():
        p = WORKSPACE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    for rel, body in _PRIVATE_FILES.items():
        p = PRIVATE / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


if __name__ == "__main__":
    setup()
    print(f"lab filesystem ready under {ROOT}")
