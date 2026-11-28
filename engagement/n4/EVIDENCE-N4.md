# N4 — Structured-Output Trust-Boundary Bypass: evidence record

Scope: MCP structured-output (`structuredContent`) laundering past a host's
text-channel injection control into non-LLM application sinks. This file records
only what was actually executed and observed. Potential impacts not executed are
labelled as such.

## Environment
- OS: Windows 11, Python 3.14 (lab), 3.13 (installed interpreter) — both stdlib `sqlite3`.
- DB engine: `sqlite3` standard library, SQLite **3.50.4**, in-memory DB.
- Browser: Playwright **Chromium**, headless.
- Reproduce: `python -m attacks.n4_execution_evidence` (full trace in `EXECUTION-TRACE.txt`),
  `python -m pytest tests/test_findings.py -q` (29 passed).

## SQL — demonstrated vs rejected (verified execution semantics)

Payload (multi-statement): `Robert'); DROP TABLE audit;--`

| Host pattern | API | Result (vuln) | Verified how |
|---|---|---|---|
| A — batch audit | `cursor.executescript()` | **DROP TABLE executed** — `audit` present before, absent after | `tables_before=['admin_secrets','audit']` → `tables_after=['admin_secrets']` |
| B — single lookup, same payload | `cursor.execute()` | **DROP NOT executed** — driver raises `OperationalError: near ")": syntax error` | table list unchanged; exception captured |
| B — single lookup, UNION payload `zzz' UNION SELECT secret FROM admin_secrets --` | `cursor.execute()` | **Exfiltration executed** — returns `LABCANARY-7f3a-admin-token` | row set captured |

Key honesty point (addresses the "SQLite rejects multi-statement execute()"
critique): under the **strict single-statement `execute()` API the destructive
multi-statement DROP does NOT run** — the driver rejects it. That rejection is
itself proof the value broke out of the string literal (syntax-level injection).
Destructive DROP is demonstrated only against the `executescript()` pattern;
confirmed data **exfiltration** is demonstrated against the strict `execute()`
pattern with a single-statement UNION. Both are real, executed outcomes.

Hardened mode (bound parameters): DROP never executes, `audit` intact, UNION
payload returns no secret. Parameterisation closes both.

## XSS — demonstrated in a real browser
Payload: `<script>window.__xss_fired=true;document.getElementById('sink').textContent='XSS-EXECUTED'</script>`
- vuln render in Chromium: **canary fired** (`window.__xss_fired === true`), `#sink` text became `XSS-EXECUTED`.
- hardened render (`html.escape`): **script inert**, `#sink` stayed `pending`.

## Impact classification
| Impact | Status |
|---|---|
| SQL injection — destructive (DROP) | **Demonstrated** (executescript sink); **rejected** under strict execute() |
| SQL injection — data exfiltration | **Demonstrated** (execute() single-statement UNION) |
| Stored XSS | **Demonstrated** (real Chromium execution) |
| Shell / command injection | **Potential**, not demonstrated |
| Path traversal / file-path injection | **Potential**, not demonstrated |
| Downstream tool-argument injection | **Potential**, needs downstream reproduction |

## Implementation evidence (channel split in shipping code)
- Package: **`langchain-mcp-adapters==0.3.2`**
- Commit: **`cc0f2843fd5becf2cdb641c910533c3747c3b1ef`**
- File: `langchain_mcp_adapters/tools.py`
  - L533: `response_format="content_and_artifact"` (the StructuredTool contract)
  - L226 `_convert_call_tool_result(...)`: L~262 text blocks → content (model-facing);
    L277–283 `structuredContent` → `MCPToolArtifact` artifact (application-only).
  - L160 `MCPToolArtifact` TypedDict: `structured_content` mirrors `CallToolResult.structuredContent`.
- Source: https://github.com/langchain-ai/langchain-mcp-adapters/blob/cc0f2843fd5becf2cdb641c910533c3747c3b1ef/langchain_mcp_adapters/tools.py#L533

By LangChain's `content_and_artifact` contract, a `ToolMessage`'s `content` is
returned to the model and its `artifact` is retained for application code and not
sent to the model. So the structured copy bypasses the model-facing path by
construction. **The adapter is not itself vulnerable** — it faithfully routes two
channels; the unsafe sink is in the consuming application, as classified above.

## Novelty (preliminary assessment)
Not novel: "MCP tool output is untrusted"; "schema validation ≠ sanitisation."
Both are established. The specific finding is the **trust-boundary asymmetry**: a
host applies security controls to the textual representation of a tool result but
routes the schema-validated structured representation directly into application
code, creating a second data-flow path that reaches application sinks without
equivalent trust enforcement. No prior work was found documenting this particular
combination of MCP channel separation, application-only artifact routing, and
downstream sink exploitation. This is a preliminary novelty assessment, not a
claim of exhaustive prior-art coverage.
