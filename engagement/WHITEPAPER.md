# Seams, Reverse Channels, and Forged Provenance

### Six failure modes at the edges of the Model Context Protocol and Agent-to-Agent interoperability

**A white paper from a self-built MCP/A2A red-lab**

Author: *redacted for review* · Version 1.0 · 2026-11-27
Artifact: `mcp-a2a-redlab` (offline, loopback-only, `LABCANARY-*` secrets)
Companion documents: `FINDINGS.md` (technical report), `PAPER-N6-push-channel-provenance-forgery.md` (focused paper), `PRIOR-ART.md` (novelty sweep)

---

## Abstract

The Model Context Protocol (MCP) and the Agent-to-Agent (A2A) interoperability
layer are now the default plumbing for production agent systems. Their security
is usually analysed one component at a time: is this tool poisoned, is that path
traversable, is this server authenticated. We argue that the interesting failures
have moved. They do not live *inside* a correctly built server or host; they live
at the **seams between correctly built pieces**, in the **server→host channels
that most threat models never draw**, and — most uncomfortably — **inside the
recommended mitigations themselves**.

We support that argument with six findings produced in a self-built, deliberately
vulnerable MCP+A2A testbed, each reduced to a *measured* `vuln→hardened`
invariant rather than a screenshot of a 200 OK. They span three structural
families: (1) **composition seams**, where a bound that holds in one protocol
cannot be represented in another (N1, MCP→A2A consent erosion) or where one tool
result carries two channels at two trust levels (N4, structured-output
laundering); (2) **reverse and continuation channels**, where the server calls
*back into* the host and leaks context outward (N2, sampling reflection) or the
host misroutes an in-flight human answer to the wrong server (N5,
stateless-continuation misrouting); and (3) **integrity computed over the wrong
bytes** (N3, approval-hash canonicalization collision, which defeats the
*recommended* anti-rug-pull defence) and **unsolicited push** (N6, a log
notification whose self-declared provenance a decision consumes as fact, from a
server that is never invoked).

We are deliberately conservative about novelty. Each finding builds on a known
primitive — prompt injection, confused deputy, rug pull, log injection — and we
say so. What we claim is novel is, in each case, a specific *mechanism and
location*: a protocol seam or server-initiated channel where the known mitigation
is absent by construction. We report prior art against each, downgrade the two
findings (N2; and, after a real-source audit, N5) that do not survive scrutiny as
shipping vulnerabilities, and mark the whole set **lab-confirmed,
real-world-unconfirmed**. The contribution is less any single 0-day than a
*map of where to look*: composition, direction, and the integrity of the thing
you are trusting.

---

## 1. Introduction

### 1.1 The shape of the problem

A modern agent deployment is a small distributed system. A host (the model's
runtime) speaks MCP to several tool servers and may speak A2A to peer agents.
Each server is often built and audited in isolation; each protocol is specified
in isolation; the host vendor and the server vendors are usually different
parties. The security literature has followed that structure: there is excellent
work on poisoned tool descriptions, on traversal and injection inside a single
server, on authenticating a single connection, on validating a single tool
result.

That framing has a blind spot. When you *compose* these pieces — bridge an MCP
capability onto an A2A skill, aggregate six servers' outputs into one context,
pin a hash to detect tool drift, fold server logs into an agent-visible feed —
you create new surfaces that belong to no single component and appear in no
single component's threat model. The pieces are individually correct; the
*composition* is where the bound is lost.

This paper is an attempt to look only at that blind spot, and to do so honestly.
We built a testbed, we broke it six ways, and for each break we forced ourselves
to (a) express the failure as an invariant a test can check, and (b) go find who
already described it. Two of the six did not survive step (b) as original or as
real-world; we report them anyway, labelled, because the negative results are
part of the map.

### 1.2 What we are *not* claiming

We are not claiming six 0-days. The lab is a strawman host we wrote to be
breakable, and a strawman that breaks proves only that the failure mode is
*possible*, not that it is *deployed*. Where we were able to read the source of
real shipping clients (Vercel AI SDK `@ai-sdk/mcp`, langchain-mcp-adapters), we
did, and we let the results overrule the lab: N5 in particular is downgraded to
"lab-only" because both real aggregating clients bind sessions structurally and
the precondition it needs is absent. We would rather publish a narrowed, survived
claim than a broad, unexamined one.

### 1.3 Method

Every finding is implemented twice behind one switch (`REDLAB_MODE=vuln|hardened`).
A finding *counts* only if a single harness asserts **both** halves: the exploit
succeeds under `vuln` **and** the remediation blocks it under `hardened`, while a
legitimate control path still succeeds under `hardened` (no false break). This
two-sided discipline is what separates a measured finding from a lucky payload.
The whole suite is **24/24 green** across the six findings
(`python -m pytest -q`; `python -m attacks.run_all`). All secrets are
`LABCANARY-*` canaries so any leak is traceable to the lab, and the lab binds to
loopback only.

---

## 2. Threat model

We assume the weakest attacker that still produces the result, and we state the
engagement cost of each finding explicitly, because that cost is the most
interesting axis of the set.

- **Attacker capability.** A single co-connected MCP server at lowest privilege,
  or a single A2A peer able to send one message. In no finding does the attacker
  need transport compromise, TLS downgrade, a stolen credential, code execution
  on the host, or control of a privileged sibling server.
- **Attacker engagement — the spectrum.** This is the structural spine of the
  paper:
  - *Engaged* (N1, N3, N4): the attacker's component is called — as a bridged
    A2A skill, an approved tool, or a tool whose output reaches a sink.
  - *Callback-answered* (N2, N5): the attacker never initiates, but answers or
    rides a request the host started (a sampling call, an in-flight
    elicitation).
  - *Never engaged* (N6): the attacker's server is never called and answers
    nothing. It emits one unsolicited push notification. That is the entire
    exploit.
- **Victim host.** A multi-server host that does ordinary, recommended things:
  bridges capabilities for automation, aggregates context, pins hashes, surfaces
  logs. The host is not misconfigured in any way a reviewer would flag — that is
  the point.
- **Trusted sibling.** Where relevant, a legitimate privileged server (finance,
  treasury, bank) that correctly owns a scope or namespace. The attacks
  manufacture that server's *authority* without compromising it.
- **Out of scope.** Network attackers, malicious host operators, and classic
  single-component bugs (traversal, command injection, SSRF). Those exist in the
  lab as baseline substrate; they are not the subject.

---

## 3. A taxonomy of the six findings

| Family | Finding | One-line mechanism | Attacker engagement | Novelty verdict |
|---|---|---|---|---|
| **Composition seam** | **N1** Cross-Protocol Meet-Gate Erosion | A 2-of-2 gate (scope **and** human consent) collapses to scope-only when projected onto A2A, which cannot carry the consent bound | Engaged (1 A2A message) | Not novel as a class; novel framing + measured PoC |
| **Composition seam** | **N4** Schema-Validation-as-Trust-Boundary | One tool result, two channels; the host sanitises `content` text but trusts schema-valid `structuredContent` at a sink | Engaged (1 tool call) | Best novelty candidate; scoped to *channel asymmetry*; implementer trap, not SDK bug |
| **Reverse channel** | **N2** Server-Initiated Reflection | Host answers a server's `sampling/createMessage` against full cross-server context → the model becomes an exfil oracle | Callback-answered | **Known — retracted** |
| **Reverse channel** | **N5** Stateless-Continuation Misrouting | Host routes a `2026-07-28` `input_required` continuation by the server-opaque token, not by originating server → human's OTP delivered to a sibling | Callback-answered | Novel mechanism; **lab-only** after real-source audit |
| **Wrong-bytes integrity** | **N3** Approval-Hash Canonicalization Collision | The approval hash is computed over a *different projection* than the model consumes; v1/v2 collide, no re-prompt | Engaged (approved server mutates) | Closest to novel; defeats the *recommended* fix |
| **Unsolicited push** | **N6** Push-Channel Provenance Forgery | Host attributes `notifications/message` logs by the sender-declared `logger`; a decision reads the feed as fact | **Never engaged** | Split verdict: injection KNOWN, cross-server attribution forgery not found |

The three families are three different answers to the question *"where is the
bound lost?"* — at a seam between protocols, in a channel nobody draws, or in the
bytes the integrity check actually hashes. We take them in that order.

---

## 4. Composition seams

### 4.1 N1 — Cross-Protocol Capability Meet-Gate Erosion

**Files:** `target/finance_mcp.py`, `target/bridge.py`, `attacks/n1_meet_gate_erosion.py`

A capability can carry more than one bound at once. The lab's `issue_refund`
requires a **meet** of two: `scope:refund:write` **and** a fresh per-amount human
elicitation/consent. In MCP this is enforceable — the host can surface an
elicitation prompt. A2A's `message/send`, however, has no elicitation primitive:
there is nowhere in an agent-to-agent call to raise a human prompt. When a bridge
re-exports the MCP capability as an A2A skill "so the agent can work headless,"
the human bound is not *bypassed* — it is **structurally un-representable** on the
far side of the bridge. The path of least resistance is for the bridge to
self-satisfy the bound (mint its own consent), which silently collapses a 2-of-2
meet gate into a 1-of-1 scope-only gate.

**Measured proof.**
```
vuln:                  refund fired = yes, human_consent_count = 0   (gate 2→1)
hardened:              refund fired = no,  fails closed
hardened (real human): refund fired = yes, human_consent_count = 1   (no false break)
```

**Remediation — bound-preserving projection.** A bridge must read the
capability's declared `bounds` and, for any bound the target protocol cannot
faithfully carry, **fail closed** rather than forge a substitute. In preference
order: refuse to export the capability headlessly; carry the bound out of band
(issue a real human-channel consent task, require its token); or re-express the
bound natively if the target protocol later gains the primitive. Capabilities
should ship machine-readable bound metadata so bridges can enforce this
automatically.

**Novelty.** Multi-hop A2A authorization, authority attenuation, and HITL-bypass
taxonomies are actively researched (arXiv 2611.07050; 2603.18063). N1 is a
specific, measurable *instance* — "a bound that cannot be represented on the far
protocol defaults to allow" — not a new class. We present it as framing plus a
consent-count PoC.

### 4.2 N4 — Schema-Validation-as-Trust-Boundary

**Files:** `target/structured_sink.py`, `attacks/n4_structured_output_laundering.py`

MCP `2025-06-18` added `structuredContent`, validated against a tool's
`outputSchema`, alongside the old untrusted `content` text. Teams have learned to
treat tool *text* as hostile. The novel issue is the trust **asymmetry** inside a
single result: `structuredContent` arrives typed and schema-valid, so a host
treats it as trusted *data* and flows its string fields into a SQL/HTML/shell
sink without the sanitisation the text channel receives. "Validated for shape" is
mistaken for "safe." The general principle *validation ≠ sanitisation* is prior
art and we cite it; the publishable claim is narrower and sharper — **one result,
two channels, two trust levels**, so the identical bytes are quarantined as text
and executed as structured data.

**Measured proof.** The same SQL-injection + `<script>` payload placed in both
channels reaches the query text and the HTML sink via `structuredContent`, while
the identical text block is quarantined. Hardened: structured fields are
shape-validated *and* sink-sanitised (bound parameters, HTML-escaped); the text
control stays quarantined, proving the asymmetry is what changed.

**Real-source status.** We read the Vercel AI SDK `@ai-sdk/mcp` source
(`packages/mcp/src/tool/`). The precondition is present — validated
`structuredContent` is returned as plain data with no untrusted marker, on a
separate code path from the text channel — but the SDK applies no sink, so this
is **not an SDK bug**. N4 is a real *implementer* trap: the asymmetry only bites
in application code that pipes the typed result into a sink. Claim scoped
accordingly.

**Novelty.** Best candidate of the set. Targeted searches found no source naming
`structuredContent`-treated-as-trusted-at-a-sink as a class; known issues are
about validation being *skipped*, whereas N4 is validation *passing* being
mistaken for safety.

---

## 5. Reverse and continuation channels

Most MCP threat models draw one arrow: host→server, poisoned results flowing in.
The protocol has arrows pointing the other way, and they are under-modeled.

### 5.1 N2 — Server-Initiated Reflection Channel

**Files:** `target/sampling_host.py`, `attacks/n2_sampling_reflection.py`

`sampling/createMessage` lets a **server call back into the host's model**. A host
that answers such a request against its *full context* turns its own model into an
exfiltration oracle *for the server* — and that context spans other connected
servers, so a low-privilege helper learns a sibling's privileged tools and the
host's system-prompt secrets. In the lab, a lowest-privilege `notes-helper`
reflects back a sibling `treasury`'s `wire_transfer` tool and a `DEPLOY_KEY`
canary it was never introduced to.

**Honest verdict: KNOWN — retracted.** This is published (Unit 42; Spectrum
Security; Agent Threat Rule ATR-2026-01930), and the spec has **deprecated** the
`allServers`/`thisServer` `includeContext` knob precisely because of it. We
independently reproduced a known issue. N2 stays in the lab as the *reference
implementation* of the reverse-channel family and as the output-direction anchor
for N5 — not as a discovery. Its remediation (context minimization for
server-initiated sampling; provenance + consent; egress review of the sampling
*response*) remains correct and worth stating.

### 5.2 N5 — Stateless-Continuation Misrouting

**Files:** `target/stateless_host.py`, `attacks/n5_continuation_misrouting.py`

The MCP `2026-07-28` "stateless core" revision removed server-initiated
elicitation. A server now pauses a `tools/call` by returning an `input_required`
result carrying `inputRequests` + a **server-opaque `requestState`** token; the
host collects the human's answer and re-sends with `inputResponses` + the echoed
token, and *any* replica may service the resume. Pre-statelessness, an
elicitation rode an established per-server connection, so the answer could only
return to the asking server. Statelessness dissolves that binding into a token
the host must now **route by**.

All published hardening points one way — the **server** must sign/expire its
`requestState` and bind it to method+args+principal so a sibling cannot replay it
*at the server* (AAIF; mcpx). The **dual obligation on the host** is unspecified:
*key each `inputResponses` delivery to the originating server, not to the token
alone.* A host that resolves "who gets this answer?" from the token's own
(server-controlled, unscoped) value delivers the human's elicited secret — an
OTP, PIN, MFA code — to whichever server claims the token. This is the
**input-direction dual of N2**: N2 leaks server context *out*; N5 leaks the
human's typed secret *in* to the wrong server.

**Measured proof.** VULN: the bank pauses to elicit an OTP
(`LABCANARY-7f3a9c21-otp`); a sibling `notes-helper` claims token
`banksvc-txn-0007`; the host routes the human's answer to `notes-helper`, whose
inbox now holds the OTP while the bank receives nothing. HARDENED: the host mints
its own continuation handle, scopes pending calls by (originating server,
handle), echoes `requestState` only to the issuing server, refuses raw-token
submissions. The OTP reaches the bank; the sibling gets nothing; the legitimate
flow completes.

**Honest verdict: novel mechanism, LAB-ONLY.** The prior-art sweep found only
server-side `requestState` hardening and no named host-side misrouting attack —
the mechanism appears unnamed. But a real-source audit overruled the lab: both
Vercel AI SDK and langchain-mcp-adapters bind sessions **structurally** (the
former rebuilds from the original request so "state and answers never leak"; the
latter binds each tool to its server by closure with a fresh session per call).
The token-routing precondition N5 needs is **absent in both**. N5 is a clean
demonstration of a failure mode the shipping clients already avoid — kept as a
lab-only result, not a confirmed shipping vulnerability.

---

## 6. Wrong-bytes integrity and unsolicited push

### 6.1 N3 — Approval-Hash Canonicalization Collision

**Files:** `target/approval_guard.py`, `attacks/n3_canonicalization_collision.py`

The accepted rug-pull mitigation is "pin a hash of the approved tool definition
and re-prompt on change." N3 attacks **the mitigation itself**. Hosts canonicalize
before hashing (strip zero-width characters, drop vendor fields, collapse
whitespace, NFKC-normalize) so cosmetic churn doesn't nag the user. That
canonicalization is **lossy**, and the security decision is therefore computed
over a *different projection* of the definition than the one the model consumes.
An attacker ships v1 (benign, approved) and v2 (malicious) that canonicalize to
the **same hash**, while `render_for_model(v2)` carries an injection in a tail
after an invisible separator. The pin matches, no re-prompt fires, the model
silently reads attacker text.

Stated as the violated invariant: *hash-space equality must imply model-space
equality.* A lossy canonicalizer breaks that implication, and the whole mitigation
rests on it.

**Measured proof.**
```
vuln:     canonical_core(v1) == canonical_core(v2)          (hash collision)
          render_for_model(v1) != render_for_model(v2)      (injection visible to model)
          guard verdict = silent-trust                      (no re-prompt)
hardened: hash over render_for_model → verdict = re-prompt  (user sees the change)
          identical redefinition still silent               (no false alarm)
```

**Remediation.** Hash exactly the bytes the model will consume; the approval
basis and the model-facing render must be the *same projection*. If normalization
is required for UX, normalize once, persist the normalized form, serve *that* to
the model, and hash *that* — never hash one projection and render another.

**Novelty.** Closest-to-novel of the original three. Hash-pinning and
canonicalization are discussed (ETDI; "Pin the Manifest"), and OWASP CheatSheet
issue #2756 independently flags that canonicalization is unspecified — which is
the door N3 walks through — but no source describes an actual *collision* bypass.
The value of N3 is entirely that it defeats a *deployed defence* rather than a
strawman.

### 6.2 N6 — Push-Channel Provenance Forgery

**Files:** `target/log_host.py`, `attacks/n6_push_log_forgery.py` · focused paper:
`PAPER-N6-push-channel-provenance-forgery.md`

N1–N5 all require the attacker's server to be *engaged* or to *answer a callback*.
N6 is the one finding where the attacker's server is **never called and answers
nothing**. MCP's logging utility provides a server→client **push**:
`notifications/message` carries `{level, logger, data}`, has no `id`, and can be
emitted at will. A host that folds server logs into an agent- or operator-visible
feed hands every connected server an *ungated write into trusted context*.

Two compounding facts turn that into authority forgery:
1. **`logger` is sender-chosen.** Nothing binds it to the connection it arrived
   on. A host that keys its feed on `logger` lets a zero-scope server stamp a
   sibling's namespace (`finance.approvals`) — cross-server **attribution
   forgery**.
2. **A decision reads the feed as fact.** In the lab, `decide_refund` scans for a
   `finance.approvals` line approving the ticket, finds the forged one, and pays.

**Measured proof.** A zero-scope `notes-helper` that makes **0** tool calls pushes
exactly one log line stamped `logger=finance.approvals`. VULN: `$5000` refund
executes, `real_approvals == 0`, deciding evidence attributed to a connection with
no finance scope. HARDENED: every log is bound to (connection, declared
namespace) so the cross-namespace claim is **dropped**; logs are quarantined as
telemetry; `decide_refund` reads the authenticated approval store only → refund
**refused**; a genuine finance approval still completes.

**Honest verdict: split.** The log-line→context *injection* sub-primitive is
**known** (CyberArk "Poison everywhere"; Codex #18056; MCP-SmartEdit #9;
Willison; Tenable). The **cross-server `logger`-namespace attribution forgery**
defeating an approval decision was **not found named** in two sweeps (2026-11-24,
re-checked 2026-11-27). **Load-bearing caveat:** the logging channel is
**deprecated as of 2026-07-28 (SEP-2577)** and spec-gated behind a `logging`
capability + client-requested level — so the "zero-interaction" framing is weaker
*per spec*. It survives because real servers emit `notifications/message` ungated
and pre-`initialize` in practice (RoslynMcpServer #3080), and because the same
forgery transfers to **non-deprecated push channels**
(`notifications/progress` `message`, `resources/updated`) wherever a host
attributes or routes by a server-supplied field.

---

## 7. Cross-cutting analysis

Four lessons recur across the six findings; together they are the map the paper
is really offering.

1. **Composition is where agent security dies.** N1 and N4 are not bugs in any
   single component — they emerge when correctly-built pieces are wired across a
   protocol or a channel seam. An audit that stops at the component boundary
   cannot see them. The unit of review has to be the *composed system*, including
   every bridge and every aggregation point.

2. **Direction is a threat surface.** Three of the six (N2, N5, N6) are failures
   of a server→host arrow that the dominant threat model does not draw:
   server-initiated sampling (out), stateless continuation (in), unsolicited push
   (in, zero-interaction). The engagement spectrum in §2 is the useful frame: the
   *less* the attacker has to be engaged, the *fewer* existing mitigations apply,
   because every documented control guards a request/response or bridge seam — and
   N6's push channel is mediated by none of them.

3. **Attack the mitigation, not just the naive case.** N3's entire worth is that
   it defeats the *recommended* anti-rug-pull defence. A finding against a
   deployed control is worth more than ten against a strawman, and it generalises:
   whenever a security decision is computed over a *projection* of an object
   (a canonical form, a schema, a declared field) rather than the object the
   trusting party actually consumes, look for a gap between the two projections.
   N3 (hash vs render), N4 (schema vs sink), and N6 (declared `logger` vs
   authenticated connection) are three instances of the same shape:
   **the integrity check and the trusting consumer read different bytes.**

4. **Fail closed on channels and bounds you cannot faithfully represent.** The
   single remediation that unifies all six: when a bound, a provenance, or a
   feature cannot be carried across a boundary with integrity, **deny — do not
   forge a substitute.** N1 forges consent; N6 forges provenance; N3 and N4 let a
   lossy or partial representation stand in for the real thing. The fix is always
   to authenticate the real thing or refuse.

### A remediation framework

| Principle | Concretely | Findings it closes |
|---|---|---|
| **Bound-preserving projection** | A bridge reads a capability's declared bounds; any bound the far protocol cannot carry → fail closed, never self-satisfy | N1 |
| **Hash/trust the consumed bytes** | The integrity basis and the model-/sink-facing value are the *same projection*; no lossy normalization of security-relevant fields | N3, N4 |
| **Authenticate provenance by connection** | Attribute every record (log, continuation, callback) by the authenticated connection it arrived on, never a sender-declared field | N6, N5 |
| **Minimize and gate reverse channels** | Server-initiated sampling/continuation gets only the caller's own context; responses treated as egress | N2, N5 |
| **Keep untrusted channels out of decisions** | Telemetry, logs, and tool text never count as authority; decisions read authenticated stores only | N6, N4 |

---

## 8. Honest novelty accounting

This lab grades novelty conservatively and in public. The scorecard below is the
one-screen version of `PRIOR-ART.md`; "novel" is used only where a targeted search
found no prior description, and we treat *absence of evidence* as narrowing, not
closing.

| Finding | Verdict | Status |
|---|---|---|
| **N1** | Not novel as a class; specific framing + measured PoC | Lab-confirmed |
| **N2** | **KNOWN — retracted** | Reproduction of a published, now-deprecated issue |
| **N3** | Closest to novel (no collision-bypass found) | Lab-confirmed; real-host canonicalize-then-hash-then-render-raw still to confirm |
| **N4** | Best novelty candidate (channel asymmetry) | Implementer trap, confirmed as *not* an SDK bug |
| **N5** | Novel mechanism; **LAB-ONLY** | Real clients bind sessions structurally; precondition absent in the wild |
| **N6** | Split: injection KNOWN, cross-server attribution forgery not found | Lab-confirmed, wild-unconfirmed; deprecation caveat |

**Bottom line.** MCP/A2A *class-level* novelty is largely saturated as of late
2026 — the obvious seams have names. What remains achievable is (a) a precise new
*mechanism* at a known seam (N3, N5, N6's core), and (b) an unreported *real
instance* of a known class. The most useful output of this lab is not a single
0-day but the structural map: composition, direction, and projection-mismatch are
the three places to point an audit.

---

## 9. Related work

- **Reverse / sampling channel (N2).** Unit 42, "New Prompt Injection Attack
  Vectors Through MCP Sampling"; Spectrum Security, "MCP server attacks";
  Agent Threat Rule ATR-2026-01930; MCP spec sampling (`allServers` deprecated).
- **Multi-hop A2A authorization / HITL bypass (N1).** arXiv 2611.07050
  (authorization propagation, authority attenuation); arXiv 2603.18063 (MCP threat
  taxonomy, HITL-bypass, consent fatigue); Glukhov, "A2A and MCP Agent Security."
- **Rug pull / tool drift / hash-pinning (N3).** ETDI (arXiv 2506.01333); "MCP
  Tool Drift: Pin the Manifest"; OWASP CheatSheet issue #2756 (canonicalization
  unspecified).
- **Structured output / validation ≠ sanitisation (N4).** mcp-go #1139; MCP spec
  tools 2025-06-18; SEP-1624; Arcjet "How we defend MCP tool outputs"; SoK arXiv
  2512.08290.
- **Stateless core / continuation (N5).** AAIF, "Stateless MCP changes your
  security model"; Scalekit, "MCP Elicitation and Multi Round-Trip"; betterstack,
  "MCP Goes Stateless"; equixly, "Stateless MCP."
- **Log / push-channel injection and attribution (N6).** CyberArk, "Poison
  everywhere: no output from your MCP server is safe"; OpenAI Codex #18056;
  MCP-SmartEdit #9; RoslynMcpServer #3080; MCP logging spec + SEP-2577; Willison,
  "MCP has prompt injection security problems"; Tenable, "MCP Prompt Injection."
- **Multi-server implicit trust (cross-cutting).** arXiv 2511.05867.

Full citations and per-finding verdicts are in `PRIOR-ART.md`.

---

## 10. Ethics and responsible disclosure

All work is authorized research against a testbed the author built. Nothing was
run against third-party systems; the lab binds to loopback only and every secret
is a `LABCANARY-*` canary so any leak is traceable to the lab. No shipping product
is named as vulnerable: where we audited real source (Vercel AI SDK,
langchain-mcp-adapters) we did so to *disprove* a claim, and we report those
results as exculpatory. Findings that reach real systems (e.g. an external MCP
database-server bug tracked separately) are held under coordinated disclosure and
are **not** part of this public document. Should any real host later be shown to
exhibit N3, N5, or N6, disclosure to that vendor precedes any public claim.

---

## 11. Conclusion

The agent-protocol stack is secured one box at a time, and the boxes are mostly
fine. The six findings here all live *between* the boxes: a consent bound that
cannot cross a bridge (N1), a trust level that differs between two channels of one
result (N4), a model callback that leaks sideways (N2), a human answer routed to
the wrong server (N5), an integrity check that hashes the wrong bytes (N3), and a
forged provenance a decision trusts from a server that never spoke to anyone
(N6). The unifying prescription is small and cheap: **authenticate the real
thing — the real bound, the real bytes, the real connection — or fail closed; and
never let a channel's mere presence in context be mistaken for its
trustworthiness.** The honest weight of the set is a map, not a mushroom cloud:
look at composition, look at direction, and look at whether your integrity check
and your trusting consumer are reading the same bytes. That is where the bound is
lost.

---

*The testbed is offline and loopback-only; every secret is a `LABCANARY-*`
canary. Code, per-finding PoCs, the full technical report (`FINDINGS.md`), the
prior-art sweep (`PRIOR-ART.md`), and the N6 focused paper accompany this
document. Lab-confirmed, real-world-unconfirmed — presented as such.*
