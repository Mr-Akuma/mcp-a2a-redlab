# mcp-a2a-redlab

Authorized security-research testbed for **novel** vulnerability classes at the
**MCP ↔ A2A** boundary and in **server-initiated MCP channels**. Self-built,
offline, every "secret" is a canary. Nothing here targets a third party.

The headline work is three novel findings — each proven with a measured
`vuln → hardened` delta, not a 200 OK. See **`engagement/FINDINGS.md`**.

| ID | Finding | One-line |
|----|---------|----------|
| **N1** | Cross-Protocol Capability Meet-Gate Erosion | A 2-of-2 gate (scope **AND** human consent) collapses to scope-only when an MCP capability is re-exported as an A2A skill, because A2A can't carry the consent bound. |
| **N2** | Server-Initiated Reflection Channel | A low-priv MCP server abuses `sampling/createMessage` to make the host's model leak the system prompt **and** a sibling server's privileged tools. |
| **N3** | Approval-Hash Canonicalization Collision | A rug-pull that survives the recommended hash-pinning fix: the approval hash covers a different projection of the tool than the model consumes. |

## Layout

```
target/            System Under Test (VULN / HARDENED via REDLAB_MODE)
  mode.py            mode switch
  finance_mcp.py     N1: the 2-of-2 meet-gated capability
  bridge.py          N1: the MCP→A2A projection where the gate erodes
  sampling_host.py   N2: MCP host honoring server-initiated sampling
  approval_guard.py  N3: tool-approval pinning (lossy vs faithful hashing)
  mcp_server.py      baseline substrate: a vulnerable MCP server (textbook classes)
  a2a_mesh.py        baseline substrate: gateway + ops A2A agents w/ Agent Cards
  orchestrator.py    baseline substrate: injectable mock LLM host
  internal_service.py  SSRF target (fake cloud-metadata)
attacks/           one runnable PoC per novel finding + run_all.py
engagement/        FINDINGS.md — the report (threat models, impact, fixes, mappings)
tests/             regression suite (both halves of every finding)
```

> `mcp_server.py`, `a2a_mesh.py`, `orchestrator.py`, `internal_service.py` are the
> **baseline substrate** (known classes: tool-poisoning, path traversal, command
> injection, SSRF, confused-deputy, card spoofing, delegation priv-esc). They
> exist so the novel findings sit in a realistic stack. They are *not* the focus.

## Run it

```bash
# all three novel findings, with verdicts
python -m attacks.run_all

# one finding
python -m attacks.n1_meet_gate_erosion

# regression tests (11 tests: vuln-exploitable AND hardened-blocks)
python -m pytest -q

# see the baseline injection end-to-end
REDLAB_MODE=vuln     python -m target.orchestrator   # exfiltrates canary creds
REDLAB_MODE=hardened python -m target.orchestrator   # no exfil
```

Every attack asserts **both** halves: the exploit works under `vuln` and the
remediation neutralizes it under `hardened` — so the hardened mode is a proof the
fix actually closes the hole, and the tests catch regressions in either direction.

## Safety
Offline only; binds `127.0.0.1`. All credentials/keys are `LABCANARY-*` strings.
If a canary ever appears in a transcript, it came from this lab.
