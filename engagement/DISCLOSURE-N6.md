# Disclosure: Cross-Server `logger` Attribution Forgery in MCP Hosts

**Push-Channel Provenance Forgery (PCPF)**

- **Researcher:** Mr-Akuma
- **First published:** 2026-11-27
- **Status:** Lab-confirmed, real-world-unconfirmed. Design/mechanism disclosure — **not** a CVE against any shipping product.
- **Affected design:** MCP hosts that merge multiple servers' log notifications into an agent- or operator-visible feed keyed on the server-supplied `logger` field, where a decision path can read that feed.
- **Class mapping:** CWE-346 (Origin Validation Error) as the root cause; CWE-345 (Insufficient Verification of Data Authenticity); the laundered record reaching the model is OWASP LLM01 (Prompt Injection) / MITRE ATLAS AML.T0051 (LLM Prompt Injection) at the sink.
- **Reproduction:** `attacks/n6_push_log_forgery.py` (measured `vuln → hardened` delta); regression in `tests/test_findings.py` (5 N6 tests); full write-up in `engagement/PAPER-N6-push-channel-provenance-forgery.md`.

---

## Summary

MCP is overwhelmingly modeled as request/response: a host *calls* a server, or
*answers* a server-initiated request. Security work concentrates on those seams.
MCP also defines a fire-and-forget **server→host push channel** — the logging
utility's `notifications/message` (`{level, logger, data}`, no `id`, no reply).
Any connected server can emit it at any time, **including one the host has never
invoked and that holds no capability.**

The `logger` field is a **server-supplied** component name. Nothing in the
protocol binds it to the connection it arrived on. A host that folds server logs
into one agent-visible feed and labels each line by its claimed `logger` is
trusting a name the sender made up to decide *who a line is from*.

**Push-Channel Provenance Forgery:** a zero-scope, never-invoked server emits one
log line stamped with a **sibling's** namespace (`logger="finance.approvals"`) and
free text asserting an authoritative fact ("refund approved for ticket T-4471…").
The host files it under the victim namespace. A downstream decision reads the feed,
finds the forged record under the trusted namespace, and acts on it.

In the testbed: a server with **no finance scope**, emitting **one** notification,
having made **zero** tool calls and received **zero** callbacks, causes a **\$5000
refund with zero authenticated approvals.** Every request/response defense in the
protocol is looking the other way, because nothing requested anything.

## Root cause (one sentence)

> The host authenticates a log record by *who it claims to be from* (the `logger`
> string) instead of *which connection it actually arrived on* — and then lets log
> text count as a decision fact.

The host already *has* the true origin (the connection the packet came in on). It
records it and then chooses to believe the line's claim about itself. This is not
missing information; it is unused information.

## Fix (two independent controls — deploy both)

1. **Bind `logger` to the authenticated connection.** Namespaces are assigned by
   the **host** (from configuration), not self-declared by the server. A log whose
   `logger` falls outside the sending connection's assigned namespace is dropped
   (or relabelled `untrusted:<conn>`) and surfaced as a high-signal alert. Use a
   dot-boundary check (`== ns` or `startswith(ns + ".")`) so an owner of `fin`
   cannot claim `finance.approvals` and an owner of `finance` cannot claim
   `finance-evil`. Unknown connections own nothing (fail closed) — which also
   covers pre-`initialize` emission.
2. **Logs are telemetry, never authority.** The decision path never reads the log
   feed as fact. Authoritative state (e.g. approvals) lives in a store writable
   only by a connection holding the required scope. Control 1 protects
   *attribution*; control 2 protects *authority*; they fail independently.

> **Attacking the fix:** if namespaces are *self-declared*, control 1 checks the
> forgery against the forger and lets it through — a malicious server simply
> declares the namespace it wants to forge. The lab demonstrates this bypass and
> confirms control 2 still refuses the refund. A real implementation must
> host-assign namespaces and make them first-claim-exclusive.

## Honest scope (carried verbatim into any public claim)

- **Injection sub-primitive is prior art,** credited: the log/notification channel
  as an LLM-context injection vector is named by CyberArk's "Poison everywhere: No
  output from your MCP server is safe" and others.
- **The cross-server `logger`-namespace attribution forgery** — a powerless,
  never-invoked server impersonating a sibling's namespace to launder an
  authoritative record into a decision sink — is the part a targeted prior-art
  sweep **could not find named**. That composition is the contribution.
- **"Don't trust a payload-declared attribution field"** is a known general
  principle, independently rediscovered in several projects (BossConsole #1619,
  everruns #5234, accelo-mcp #67, Oculix #467) — none about the MCP `logger` field
  or cross-server forgery.
- **Deprecation caveat:** the logging channel (`logging/setLevel` +
  `notifications/message`) is deprecated as of 2026-07-28 (SEP-2577). Realism
  rests on implementations that still ingest it ungated and pre-`initialize`
  (RoslynMcpServer #3080), and on the forgery **transferring** to non-deprecated
  push channels (`notifications/progress` `message`; `notifications/resources/updated`).
- **Real-host status: UNPROVEN.** No shipping host has been shown keying a merged
  log feed on the unbound `logger` and reading it as fact. This is lab-confirmed,
  wild-unconfirmed, and is presented as such. It is not a 0-day.

## Audit checklist for host authors

1. Do you handle `notifications/message` at all, and does a log line reach a
   merged multi-server view, an agent-queryable trace, or the model's context?
2. Is the display/storage key the server-supplied `logger`, or a connection ID the
   host controls?
3. Who assigns namespaces — host config, or the server's own `initialize` claim?
4. Can any planner/rule/tool read the log/trace feed and act on it?

If (1) in-context, (2) `logger`, (3) server-declared, and (4) yes — you have all
four preconditions.

## Prior art (credited)

- CyberArk, *Poison everywhere: No output from your MCP server is safe* — https://www.cyberark.com/resources/threat-research/poison-everywhere-no-output-from-your-mcp-server-is-safe
- Codex #18056 (surface `notifications/message` into model context) — https://github.com/openai/codex/issues/18056
- MCP-SmartEdit #9 (log tool returned raw lines → persistent injection) — https://github.com/ERambler/MCP-SmartEdit/issues/9
- RoslynMcpServer #3080 (ungated, pre-`initialize` emission in a real server) — https://github.com/JoshuaRamirez/RoslynMcpServer/issues/3080
- Simon Willison, *MCP has prompt injection security problems* — https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/
- MCP logging spec (`logger` optional, server-supplied; SEP-2577 deprecation) — https://modelcontextprotocol.io/specification/draft/server/utilities/logging
- Attribution-field-is-not-provenance pattern: BossConsole #1619, everruns #5234, accelo-mcp #67, Oculix #467.

## Responsible use

This is authorized research against a self-built, offline testbed. Every "secret"
is a `LABCANARY-*` string. Nothing here was run against a third party. The fix is
published alongside the finding.
