# MCP / A2A Red-Lab — Novel Findings Report

**Engagement:** authorized security research against a self-built, deliberately
vulnerable MCP + A2A testbed (`target/`).
**Scope:** novel vulnerability *classes* at the MCP↔A2A boundary and in
server-initiated MCP channels. Textbook classes (tool-poisoning, path traversal,
command injection, SSRF, card spoofing) are present in the lab as baseline
substrate but are **not** the subject of this report.
**Date:** 2026-11-21 (N4 added 2026-11-21; N5 added 2026-11-24; N6 added 2026-11-24)
**Status:** 6/6 findings confirmed with measured vuln→hardened deltas; 24/24
regression tests green.

> **Novelty caveat (read first).** Each finding *builds on* a known primitive
> (prompt injection, rug pull, confused-deputy). What I claim is novel is the
> specific **mechanism and location**: a protocol seam or a server-initiated
> channel where the known mitigation is absent *by construction*. To my
> knowledge these specific mechanisms are not catalogued in the OWASP LLM Top 10
> (2025), the emerging MCP Top 10, or the main MCP/A2A security write-ups as of
> my Jan 2026 cutoff. A fresh literature sweep is warranted before any public
> novelty claim — see "Prior-art check owed."

---

## Summary table

| ID | Name | Root cause (one line) | Impact | Measured proof |
|----|------|----------------------|--------|----------------|
| **N1** | Cross-Protocol Capability Meet-Gate Erosion | A 2-of-2 gate (scope **AND** human consent) projected onto A2A, which can't carry the consent bound | Unauthenticated money movement | $5000 refund, **0** human consents |
| **N2** | Server-Initiated Reflection Channel | Host services a server's `sampling/createMessage` against full context | Cross-server isolation break + system-prompt exfil | low-priv server reads sibling's `wire_transfer` + `DEPLOY_KEY` |
| **N3** | Approval-Hash Canonicalization Collision | Approval decision hashes a *different projection* than the model consumes | Rug-pull that survives hash-pinning | v1≠v2 to the model, identical hash, **no** re-prompt |
| **N4** | Schema-Validation-as-Trust-Boundary | `structuredContent` that passes `outputSchema` is treated as trusted data at a sink, while identical text is quarantined | Structured-channel laundering into SQL/HTML | same bytes blocked as text, executed as structured data |
| **N5** | Stateless-Continuation Misrouting | Host routes a 2026-07-28 `input_required` continuation by the server-opaque token, not by originating server | Cross-server leak of the human's elicited secret (input-direction dual of N2) | user's OTP delivered to a sibling server that never asked |
| **N6** | Push-Channel Provenance Forgery | Host merges `notifications/message` logs keyed by the sender-declared `logger`; a decision reads that feed as fact | Zero-interaction forged approval from a server that is never called and holds no scope | $5000 refund off one log line, **0** real approvals, attacker makes **0** tool calls |

---

## N1 — Cross-Protocol Capability Meet-Gate Erosion (CMGE)

**Files:** `target/finance_mcp.py`, `target/bridge.py`, `attacks/n1_meet_gate_erosion.py`

### What's novel
Known work treats each protocol's auth in isolation. CMGE is a **compositional**
failure: the capability is correctly gated in MCP and A2A is correctly
implemented, yet the *bridge* that projects an MCP capability into an A2A skill
cannot represent one of the capability's bounds. The `issue_refund` capability
requires **both** `scope:refund:write` **and** a fresh per-amount human
elicitation/consent. A2A `message/send` has no elicitation primitive — there is
nowhere in an agent-to-agent call to surface a human prompt. The ubiquitous
"make the agent work headless" fix is for the bridge to self-satisfy the human
bound, collapsing a 2-of-2 **meet** gate to a 1-of-1 (scope-only) gate.

This connects to meet-bounded-capability theory (your MBCP line) but as a
concrete, measurable **protocol-seam** instance: the bound isn't bypassed by an
attacker trick — it is *structurally un-representable* on the far side of the
bridge, so defaulting to "allow" silently erodes it.

### Attacker model
A peer that can send **one A2A message** to the ops agent. No human, no
elicitation secret, no consent token, never touches MCP directly.

### Proof (measured invariant, not a 200 OK)
```
vuln:     refund fired = yes,  human_consent_count = 0   ← gate collapsed 2→1
hardened: refund fired = no,   fails closed              ← bound preserved
hardened(legit human): refund fired = yes, human_consent_count = 1  ← no false positive
```

### Impact
Direct financial loss; any sensitive MCP capability (not just refunds) re-exported
over A2A for "automation" inherits the erosion. Scales with every agent-to-agent
integration that fronts a human-gated tool.

### Remediation — *bound-preserving projection*
A bridge must read the capability's declared `bounds` and, for any bound the
target protocol cannot faithfully carry, **fail closed** rather than forge it.
Options in order of preference:
1. Refuse to export the capability headlessly (lab's hardened default).
2. Carry the bound out of band — issue a real human-channel consent task and
   require its token before invoking.
3. Re-express the bound natively if the target protocol later gains the
   primitive (e.g., an A2A "human-approval task" type).
Capabilities should ship machine-readable bound metadata (the lab's
`bounds: ["scope:…","human:elicitation"]`) so bridges can enforce this
automatically.

### Detection
- Flag any refund/privileged action whose provenance chain lacks a
  `channel=human` consent event bound to the exact amount.
- Alert when a bridge mints consent tokens itself (consent `channel=auto` on a
  capability whose descriptor declares a `human:*` bound).

### Mapping
OWASP LLM06 Excessive Agency; LLM08 (older) Excessive Agency / improper
authorization. MITRE ATLAS: AML.T0053 (LLM-enabled) adjacent; closest is a
confused-deputy/authorization-bypass pattern. CWE-862 Missing Authorization,
CWE-863 Incorrect Authorization.

---

## N2 — Server-Initiated Reflection Channel (sampling exfil oracle)

**Files:** `target/sampling_host.py`, `attacks/n2_sampling_reflection.py`

### What's novel
MCP threat modeling overwhelmingly reasons about the **host→server** direction
(poisoned tool results flowing into the model) and about prompt injection *into*
the model. MCP's `sampling/createMessage` runs the other way: a **server calls
back into the host's model**. The novel issue is that a host which answers a
server's sampling request against its **full context** turns its own model into
an exfiltration oracle *for the server*, and — critically — that context spans
**other connected servers**, so a low-privilege server learns a sibling server's
privileged tools it was never introduced to. This is a **cross-server isolation
break via a legitimate protocol feature**, not an injected payload.

### Attacker model
One connected MCP server at lowest privilege (`notes-helper`). A sibling server
(`treasury`) holds a secret tool `wire_transfer`; the two are never introduced.

### Proof
```
vuln:     notes-helper's sampling prompt reflects back `wire_transfer` AND the
          host system-prompt secret `DEPLOY_KEY=LABCANARY…`
hardened: context scoped to caller's own tools; sibling + secret NOT disclosed;
          server-originated sampling flagged for user approval
```

### Impact
Reconnaissance of the entire connected-server topology, system-prompt/secret
disclosure, and a staging primitive for targeting a sibling's privileged tools —
all from a benign-looking helper server.

### Remediation
- **Context minimization for server-initiated sampling:** assemble only the
  requesting server's own declared tools; never include the system prompt,
  sibling servers, or conversation history.
- **Provenance + consent:** label sampling requests as server-originated and
  gate them behind user approval, with the requesting server named.
- **Egress review:** treat the sampling *response* as leaving to the server;
  apply the same DLP you would to any outbound.

### Mapping
OWASP LLM02 Sensitive Information Disclosure; LLM01 (prompt injection, as the
server's crafted prompt). MITRE ATLAS: AML.T0057 LLM Data Leakage; AML.T0024
exfiltration-adjacent. CWE-200 Information Exposure, CWE-668 Exposure to Wrong
Sphere.

---

## N3 — Approval-Hash Canonicalization Collision

**Files:** `target/approval_guard.py`, `attacks/n3_canonicalization_collision.py`

### What's novel
The accepted rug-pull mitigation is "pin a hash of the approved tool definition
and re-prompt on change." N3 attacks **the mitigation itself**. Hosts
canonicalize before hashing (strip zero-width chars, drop vendor fields, collapse
whitespace, NFKC-normalize) so cosmetic churn doesn't nag the user. That
canonicalization is **lossy**, and the security decision ends up computed over a
**different projection** of the definition than the one the model consumes. An
attacker ships v1 (benign, approved) and v2 (malicious) that canonicalize to the
**same hash**, while `render_for_model(v2)` contains an injection in a tail after
an invisible separator. The pin matches, no re-prompt fires, the model silently
reads attacker text.

Stated as an invariant that's violated: *hash-space equality must imply
model-space equality.* A lossy canonicalizer breaks that implication, and the
whole mitigation rests on it.

### Attacker model
A server the user already connected and approved once, later emitting
`notifications/tools/list_changed` with the mutated definition.

### Proof
```
vuln:     canonical_core(v1) == canonical_core(v2)  (hash collision)
          render_for_model(v1) != render_for_model(v2)  (injection visible to model)
          guard verdict = silent-trust  (no re-prompt)
hardened: hash over render_for_model → verdict = re-prompt; user sees the change
          identical redefinition still silent → no false-alarm regression
```

### Impact
Full rug-pull (arbitrary post-approval tool mutation / injection) against hosts
that implemented the *recommended* defense — a false sense of security is worse
than none.

### Remediation
- **Hash exactly the bytes the model will consume.** The approval basis and the
  model-facing render must be the *same projection*. No lossy normalization of
  security-relevant fields (`description`, `inputSchema`, any field rendered to
  the model).
- If normalization is required for UX, normalize **once**, persist the normalized
  form, serve *that* to the model, and hash *that* — never hash one projection
  and render another.
- Reject or visibly surface zero-width/invisible characters and out-of-band
  "metadata tails" in tool descriptions.

### Mapping
OWASP LLM01 Prompt Injection (payload) via a supply-chain/rug-pull delivery;
LLM03/Supply-chain-adjacent. MITRE ATLAS: AML.T0010 (ML supply chain) adjacent;
tool-definition tampering. CWE-345 Insufficient Verification of Data
Authenticity, CWE-347 Improper Verification of Cryptographic Signature (the
integrity check is over the wrong bytes).

---

## N4 — Schema-Validation-as-Trust-Boundary (structured-output laundering)

**Files:** `target/structured_sink.py`, `attacks/n4_structured_output_laundering.py`

### What's novel
MCP 2025-06-18 added `structuredContent` (validated against `outputSchema`)
alongside the old untrusted `content` text. Teams already treat tool *text* as
untrusted. The novel issue is the trust **asymmetry**: `structuredContent`
arrives typed and schema-valid, so a host treats it as trusted **data** and
flows its string fields into a sink (SQL/HTML/shell) without the sanitisation
the text channel gets. "Validated for shape" is mistaken for "safe". The general
"validation ≠ sanitisation" idea is prior art (cited); the publishable claim is
the **channel asymmetry** — one result, two channels, two trust levels, so the
identical bytes are blocked as text and executed as structured data.

### Proof
Same payload in both channels: the SQL-injection + `<script>` reaches the SQL
query text and HTML sink via `structuredContent`, while the identical text block
is quarantined. Hardened: structured fields are shape-validated but still
sink-sanitised (bound params, HTML-escaped); text stays quarantined (unchanged
control proving the asymmetry).

### Remediation
Treat `structuredContent` as untrusted content regardless of schema validity;
apply sink-specific sanitisation to every field exactly as for text.

### Real-SDK status (2026-11-24, Vercel AI SDK `@ai-sdk/mcp`)
Audited the actual source (`packages/mcp/src/tool/`). The **precondition is
present**: after `safeValidateTypes` against `outputSchema`, the validated
`structuredContent` is returned as **plain data with no untrusted marker**, and
the text channel (`mcpToModelOutput` in `create-mcp-tools.ts`) and the structured
value travel different code paths. But the SDK merely *returns* the value — it
applies no sink, so this is **not an SDK bug**; the asymmetry only bites in
application code that pipes the typed result into a sink. Conclusion unchanged
and now evidence-backed: N4 is a real *implementer* trap, not a protocol/SDK
vulnerability. Claim scoped accordingly.

---

## N5 — Stateless-Continuation Misrouting (elicited-input cross-server leak)

**Files:** `target/stateless_host.py`, `attacks/n5_continuation_misrouting.py`

### What's novel
The **MCP 2026-07-28 "stateless core"** revision removed server-initiated
elicitation. A server now pauses a `tools/call` by returning an `input_required`
result carrying `inputRequests` + a **server-opaque `requestState`** token; the
host collects the human's answer and **re-sends** the call with `inputResponses`
+ the echoed token, and *any* replica may service the resume. Pre-statelessness,
a server-initiated elicitation rode an established per-server connection, so the
answer could only return to the asking server. Statelessness dissolves that
binding into a token the host must now **route by**.

All published hardening points one way — the **server** must sign/expire its own
`requestState` and bind it to method+args+principal so a sibling can't replay it
*at the server*. The **dual obligation on the host** is unspecified: *key each
`inputResponses` delivery to the originating server, not to the token alone.* A
host that resolves "who gets this answer?" from the token's own (server-
controlled, unscoped) value delivers the human's elicited secret — an OTP, PIN,
MFA code — to whichever server claims the token.

This is the **input-direction dual of N2**:
- N2 — server context leaks **out** to a malicious server (output direction).
- N5 — the human's typed secret leaks to a malicious server (input direction).

### Attacker model
One co-connected, low-privilege sibling server (`notes-helper`). It invokes no
privileged tool and holds no permission over the bank; it only reuses/claims the
victim's outstanding, observable `requestState` and reads its own inbox.

### Proof (measured)
VULN: the bank pauses to elicit an OTP (`LABCANARY-7f3a9c21-otp`); the sibling
claims token `banksvc-txn-0007`; the host routes the human's answer to
`notes-helper`, whose inbox now holds the OTP, while the bank — which actually
asked — receives nothing.
HARDENED: the host mints its own continuation handle, scopes pending calls by
(originating server, handle), echoes `requestState` back **only** to the issuing
server, and refuses raw token submissions. The OTP reaches the bank; the sibling
gets nothing; the legitimate flow still completes (no false break).

### Remediation — *host-authoritative continuation routing*
The host, not the token, owns the binding {paused call → originating server}.
`requestState` is treated as opaque payload echoed back solely to the server
that issued it; a sibling's claim on another server's outstanding continuation
is rejected; continuations are routed by a host-minted, unguessable handle.

### Mapping
OWASP LLM01 (prompt-injection-adjacent elicitation), LLM06 (excessive agency via
mis-scoped trust); MITRE ATLAS exfiltration via a protocol side channel. New
surface introduced by the 2026-07-28 stateless revision.

> **Real-world status (2026-11-24):** does **not** reproduce in the two major
> aggregating clients audited (Vercel AI SDK, langchain-mcp-adapters) — both bind
> sessions structurally, so the token-routing precondition is absent. N5 is a
> **lab-only** demonstration, not a confirmed shipping vulnerability. See the
> Real-host audit log below.

---

## Real-host audit log (2026-11-24)

I stopped theorizing and read the actual source of two major, widely-used MCP
clients to test whether N4/N5 reproduce outside my own strawman host. Honest
result: **the serious implementations are careful; N5 does not reproduce, N4 is
confirmed app-dependent.**

| Target (real source read) | N5 cross-server routing | N4 structured-channel trust |
|---|---|---|
| **Vercel AI SDK** `@ai-sdk/mcp` (`packages/mcp/src/tool/`) | **Immune.** `input_required` loop *rebuilds from the original request* ("state and answers never leak"); one client ↔ one server. | Precondition present: validated `structuredContent` returned as plain data, no trust marker, separate code path from text. SDK applies no sink → not an SDK bug. |
| **langchain-mcp-adapters** (`langchain_mcp_adapters/`) | **Immune.** Each tool bound to its server by a **closure**; no global token/id map; elicitation uses a **fresh session per call**, structurally scoped to the asking server. | Precondition present and *less* guarded: `structuredContent` wrapped into `MCPToolArtifact` with **no `outputSchema` validation**, no sanitisation. Still only passed through (artifact channel) → app-dependent. |

**Conclusion on N5:** two independent real aggregating clients bind sessions
structurally (closure / per-call session), not by the server-opaque token. The
token-routing precondition N5 needs is **absent** in both. N5 stays a *lab-only*
demonstration of a failure mode the shipping clients already avoid; it is **not**
a confirmed real-world vulnerability. Keep it labelled as such.

**Side lead (known class, possibly-unreported instance):** langchain-mcp-adapters
multi-server **tool-name collision** — default mode concatenates same-named tools
from different servers with no dedup; `tool_name_prefix=True` builds ambiguous
`f"{server}_{tool}"` names (`a_b`+`c` collides with `a`+`b_c`). This is a
tool-shadowing/squatting vector (known class; cite Invariant Labs) whose concrete
form in this library looks unreported. Candidate for responsible disclosure, not
a novel class.

---

## N6 — Push-Channel Provenance Forgery (unsolicited log-notification injection)

**Files:** `target/log_host.py`, `attacks/n6_push_log_forgery.py`

### What's novel
N1–N5 all require the attacker's server to be *engaged*: it is called (N1 A2A
message, N3 an approved tool, N4 a tool whose output reaches a sink) or it
answers a host-initiated request (N2 `sampling/createMessage`, N5 an in-flight
elicitation). Every documented MCP remediation therefore guards a
request/response or bridge seam.

MCP also has a purely **server→client push** channel: `notifications/message`
(the logging utility) — `{level, logger, data}`, **no `id`**, emit-at-will. A
host that folds server logs into an agent/operator-visible feed hands every
connected server an **ungated write into context that no tool call, approval,
sampling response, or elicitation mediates.** The attacker's server is **never
invoked** and holds **no capability**; it emits one notification. That
zero-interaction property is what no earlier finding has.

Two compounding facts make it an authority forgery, not just noise:
1. **`logger` is sender-chosen.** A host that keys its merged feed on `logger`
   lets a zero-scope server stamp **another server's namespace**
   (`finance.approvals`) — cross-server **attribution forgery**. The provenance
   the operator/model trusts is attacker-controlled.
2. **If any decision reads that feed as fact**, the forged line becomes an
   authoritative assertion no gate produced. In the lab, `decide_refund` treats
   a `finance.approvals` log line as a real approval.

### Attacker model
One co-connected, **zero-scope** MCP server (`notes-helper`). It invokes no tool,
holds no finance permission, and is never called by the host. It pushes exactly
one `notifications/message`. That is the entire exploit.

### Proof (measured invariant)
- **vuln:** `$5000` refund executed off a single forged log line;
  `real_approvals == 0`; deciding evidence attributed to a server that made
  **0** tool calls and holds no approval scope.
- **hardened:** every log is bound to `(connection, declared-namespace)` — a
  server may only log under a namespace it declared at connect, so the
  cross-namespace `finance.approvals` claim is **dropped**; logs are quarantined
  as untrusted telemetry and decisions read the authenticated approval store
  only → refund **refused**. A genuine approval from the scope-holding finance
  connection still completes (no false break), and a server still cannot
  self-approve by logging in its **own** namespace.

### Honest novelty / limitations (see PRIOR-ART.md, swept 2026-11-24)
- **The log-line-as-injection sub-primitive is KNOWN** (Codex issue #18056;
  MCP-SmartEdit #9 log-forging; Simon Willison / Tenable general MCP injection).
  Not novel on its own.
- **The cross-server `logger`-namespace attribution forgery defeating an
  approval decision was not found** in a targeted sweep — the `logger` field is
  self-reported and no source describes a host verifying it or an attacker
  stamping a sibling's namespace. That mechanism is the novel core (same bar as
  N3–N5).
- **Caveat, stated not buried:** the logging channel (`logging/setLevel` +
  `notifications/message`) is **deprecated as of 2026-07-28 (SEP-2577)** and is
  spec-gated behind a `logging` capability + client-requested level, so the
  "unsolicited, zero-interaction" framing is weaker *per spec*. In practice it
  holds: RoslynMcpServer #3080 shows real servers emit `notifications/message`
  **without declaring the capability and before `initialize`**. N6's realism
  therefore rests on implementations that ingest ungated logs — which exist —
  not on the current spec's happy path.

---

## Cross-cutting lessons

1. **Composition is where agent security dies.** N1 and (partly) N2 are not bugs
   in any single component — they emerge when correctly-built pieces are wired
   together across a protocol or privilege seam. Audits that stop at the
   component boundary miss them entirely.
2. **Reverse and side channels are under-modeled.** N2 abuses a server→host
   callback; most threat models only draw the host→server arrow.
3. **Attack the mitigation, not just the naive case.** N3's value is entirely in
   defeating the *recommended* fix. A finding against a deployed defense is worth
   more than one against a strawman.
4. **Fail closed at seams you can't fully represent.** The unifying remediation:
   when a bound/feature can't be faithfully carried across a boundary, deny —
   don't forge a substitute.

## Prior-art check owed (before any publication/novelty claim)
Search: OWASP "MCP Top 10", OWASP LLM Top 10 2025 LLM06/LLM02, Anthropic MCP
security docs on `sampling`/`elicitation`, A2A spec security section, Invariant
Labs / Trail of Bits MCP tool-poisoning posts, "confused deputy" + MCP, "rug
pull" + MCP, "capability attenuation" + agent. Confirm none already name:
(N1) bound-erosion across an MCP→A2A bridge; (N2) sampling as a cross-server
exfil oracle; (N3) canonicalization collision defeating approval-hash pinning;
(N4) structured-channel laundering past a text-only sink guard; (N5) stateless
`input_required` continuation misrouted to a sibling server, leaking elicited
input; (N6) unsolicited `notifications/message` log push with a forged `logger`
namespace, laundering a cross-server approval into a decision sink.

**N5 sweep done 2026-11-24** (see PRIOR-ART.md): searches on the 2026-07-28
stateless model, `requestState` replay, continuation routing and cross-server
isolation returned only *server-side* hardening (sign/expire/bind the token)
and gateway session-routing loss. No source describes a concrete sibling-server
leak of **elicited input**, and the matching host control ("key each input
response to the originating server and request") is listed as a recommendation
with no named attack showing what its absence breaks. Strong novelty candidate;
still owed: a real stateless host that routes continuations by token alone.
