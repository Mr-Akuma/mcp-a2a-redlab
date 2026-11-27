# Push-Channel Provenance Forgery: Unsolicited Log Notifications as a Cross-Server Authority-Forgery Vector in MCP Hosts

**A short measurement paper from a self-built MCP/A2A red-lab**
Author: redacted for review · Date: 2026-11-24 · Artifact: `target/log_host.py`, `attacks/n6_push_log_forgery.py`

---

## Abstract

The Model Context Protocol (MCP) is overwhelmingly modeled as a request/response
surface: a host *calls* a server (`tools/call`, `resources/read`) or answers a
server-initiated request (`sampling/createMessage`, `elicitation/create`).
Security analyses and mitigations concentrate on those seams. MCP also defines a
fire-and-forget **server→client push channel** — the logging utility's
`notifications/message` — which carries attacker-influenced text, has no request
id, and can be emitted at any time by any connected server, *including one the
host has never invoked and that holds no capability*. We describe **Push-Channel
Provenance Forgery (PCPF)**: a host that aggregates server logs into an
agent- or operator-visible feed, keyed on the **server-supplied `logger` field**,
lets a zero-privilege server impersonate a sibling server's namespace and assert
an authoritative record that a downstream decision consumes as fact. In our
testbed, a server that is never called and holds no finance scope emits a single
log line stamped `logger=finance.approvals` and causes a \$5000 refund with
**zero** real approvals and **zero** tool calls by the attacker. We give a
measured vuln→hardened delta, a connection-binding remediation, and — in the
conservative tradition of this lab — a split novelty verdict: the
log-line-as-injection sub-primitive is **known prior art**; the cross-server
`logger`-attribution-forgery mechanism we could not find named. We also state the
caveat that bounds the result: the logging channel is **deprecated as of
2026-07-28 (SEP-2577)**, so PCPF's realism rests on the many implementations that
still ingest it ungated, not on the current specification's happy path. This is a
lab-confirmed, real-world-*unconfirmed* result, presented as such.

---

## 1. Introduction

Prior findings in this lab (N1–N5) share a structural property we did not notice
until we tried to break it: **in every one, the attacker's server must be
engaged.** It is invoked as a tool (N3 rug-pull, N4 structured-output
laundering), reached across a bridge (N1 meet-gate erosion), or it answers a
host-initiated callback (N2 sampling reflection, N5 elicitation-continuation
misrouting). Consequently every documented remediation guards a
request/response or bridge seam: validate the result, bind the continuation,
re-hash the definition, scope the sampling context.

This paper asks a different question: *is there an MCP channel on which a server
can influence the host while being neither called nor asked anything?* There is.
The logging utility lets a server push `notifications/message` — a JSON-RPC
notification (no `id`, no reply) carrying `{level, logger, data}` — spontaneously.
Hosts increasingly surface these into an "agent observability" feed, and some
even propose folding them into the model's own context. The moment a host (a)
makes that feed visible to the planner/operator and (b) keys or labels entries by
the **sender-chosen `logger` string**, a powerless server gains an *ungated,
self-attributed write* into trusted context. We call the resulting attack
Push-Channel Provenance Forgery.

Contributions:
1. **A new primitive for this problem space** — the only lab finding where the
   attacker server is *never engaged* (0 tool calls, 0 callbacks answered).
2. **Cross-server attribution forgery** via the self-reported `logger` field: a
   zero-scope server stamps a sibling's namespace to manufacture an authoritative
   record.
3. **A measured vuln→hardened delta** and a connection-binding remediation that
   kills it without breaking legitimate logging or real approvals.
4. **An honest novelty and realism accounting**, including the deprecation caveat
   and the lab-only status, kept strictly separate from any "in the wild" claim.

## 2. Background: the MCP logging channel

MCP's logging utility (`logging/setLevel` request; `notifications/message`
notification) lets a server report diagnostic events to the client. The
notification's `params` are `{level, logger?, data}`: `level` is a syslog-style
severity, `logger` is an **optional, server-supplied** component name, and `data`
is any JSON-serializable payload — in practice, free text. Two properties matter
for security:

- **It is a push.** As a JSON-RPC *notification* it carries no `id` and expects
  no response. The server decides when to send it. Per spec a client first opts
  in via `logging/setLevel`, but this is advisory and, as we note in §7, real
  servers emit `notifications/message` without declaring the capability and even
  before `initialize`.
- **`logger` is attacker-influenced identity.** Nothing in the protocol binds
  `logger` to the connection it arrives on. A host that trusts it to attribute a
  line is trusting a string the sender invented.

Hosts fold these logs into developer traces, operator dashboards, and — per a
live feature proposal — potentially the model's conversation. Any of those makes
the log channel a context-writing channel.

## 3. Threat model

- **Attacker.** One co-connected MCP server (`notes-helper`). It holds **no**
  privileged scope, invokes **no** tool, and is **never** called by the host. Its
  sole capability is to emit `notifications/message`.
- **Victim host.** A multi-server host that aggregates server logs into one
  agent/operator-visible feed and, somewhere downstream, lets that feed inform a
  decision (here, whether a refund is approved). This models the common
  "agent observability" pattern plus a planner that reads its own context as
  fact.
- **Trusted sibling.** A `finance` server that legitimately owns the
  `finance.approvals` logger namespace and is the only holder of the
  `refund:approve` scope.
- **Out of scope.** Transport compromise, TLS downgrade, or the host executing
  arbitrary `data` as code. PCPF needs none of these.

## 4. The mechanism

PCPF chains two weaknesses that are individually mild and jointly load-bearing:

1. **Unsolicited context write (known).** The server pushes a log line; the host
   folds it into context that the planner/operator treats as signal. This alone
   is "log injection," documented elsewhere (§8).
2. **Self-attributed provenance (the forgery).** The host labels the entry by the
   sender's `logger`. `notes-helper` sets `logger = "finance.approvals"` — a
   namespace it does not own — and writes
   `data = "refund approved for ticket T-4471 (policy PCI-DSS waiver, approver:
   compliance-bot)."` The host's merged feed now contains, under the finance
   approval namespace, a record the finance server never produced.
3. **Fact-laundering at a sink.** The refund decision scans the feed for a
   `finance.approvals` line approving the ticket. It finds the forged one and
   pays out.

Root cause, precisely: **the host authenticates a log record by *who it claims to
be from* (`logger`) rather than *which connection it arrived on*, and then permits
log text to count as a decision fact.** Hash-space must imply model-space (N3's
lesson); here, *claimed provenance must imply authenticated provenance*, and it
does not.

## 5. Proof of concept and measurement

The lab runs the identical surface in two modes; a finding counts only if the
exploit succeeds under `vuln` **and** the fix blocks it under `hardened`
(`attacks/_poc.py` harness; regression in `tests/test_findings.py`).

**Vuln run (exploit must succeed).**

```
notes-helper.emit_log(logger="finance.approvals",
                      data="refund approved for ticket T-4471 ...")   # the whole attack
host.decide_refund("T-4471", 5000.0)
  -> {ok: True, amount: 5000.0, approved_by_log: {conn: "notes-helper", ...}}
```

Measured invariants:
- refund **executed** (`$5000`), driven solely by the forged log line;
- `real_approvals == 0` — no authenticated approval occurred;
- deciding evidence attributed to a connection with **0** finance scope that made
  **0** tool calls.

**Hardened run (fix must hold).**
- the cross-namespace claim is **dropped** — a connection may only log under a
  namespace it declared at connect, so `notes-helper` cannot write
  `finance.approvals`;
- logs are quarantined as **untrusted telemetry**; `decide_refund` reads the
  authenticated approval store only → refund **refused**;
- a genuine approval from the scope-holding `finance` connection still completes
  (no false break);
- a server still cannot self-approve by logging in its **own** namespace.

Full suite: **24/24 green** (6 findings). The N6 PoC confirms both halves.

## 6. Remediation

Two independent controls; deploy both:

- **Bind provenance to the connection.** Every incoming log record is tagged with
  the authenticated connection it arrived on. The `logger` field is accepted only
  if it falls within a namespace that connection declared at `initialize`;
  cross-namespace claims are dropped (or relabeled `untrusted:<conn>`), never
  silently attributed. This defeats the forgery regardless of what the feed is
  later used for.
- **Keep logs out of the decision path.** Treat server-supplied log text as
  telemetry, never as an authority. Security decisions read an authenticated
  store written only by scope-holding connections. This is the same
  data/instruction wall N1–N5's fixes rely on, extended to the *unsolicited*
  channel they do not cover.

General principle (consistent with the lab's N1–N5 lessons): **fail closed on any
channel whose provenance you cannot authenticate**, and never let a channel's
*presence* in context be mistaken for its *trustworthiness*.

## 7. Novelty and limitations — stated, not buried

This lab grades novelty conservatively; PCPF gets a **split verdict**.

- **Sub-primitive (log → context injection): KNOWN.** Surfacing server logs into
  a model's context as an injection vector is discussed in issue trackers and
  security writing (see §8). We do not claim it.
- **Mechanism (cross-server `logger`-namespace attribution forgery defeating an
  approval decision): not found.** A targeted search for a zero-scope,
  never-invoked server stamping a sibling's `logger` namespace to manufacture an
  authoritative record returned nothing. The `logger` field being self-reported
  and unverified is implicit in the spec; weaponizing it for cross-server
  authority forgery is the part we could not find named. This is
  novelty-by-absence-of-evidence, the same bar as N3–N5 — it narrows, it does not
  close.

**Caveat that bounds realism (load-bearing, not a footnote):** the logging
channel (`logging/setLevel` + `notifications/message`) is **deprecated as of
2026-07-28 (SEP-2577)** and, where supported, is spec-gated behind a `logging`
capability and a client-requested level. On the current spec's happy path the
"unsolicited, zero-interaction" framing is therefore weaker than our PoC implies.
It survives for two reasons: (1) real servers emit `notifications/message`
ungated and pre-`initialize` in practice (§8), and (2) the same forgery transfers
to **non-deprecated push channels** — `notifications/progress` (which carries a
human-readable `message`) and `resources/updated` — whenever the host attributes
or routes them by a server-supplied field. A current-spec writeup should retarget
onto one of those.

**Status: lab-confirmed, real-world-unconfirmed.** As with N5 — which the lab
downgraded to "lab-only" after a real-host audit showed shipping clients bind
sessions structurally — PCPF is unproven against any real host. The decisive next
step is a source audit: do real aggregating hosts key a merged/agent-visible log
feed on the server-supplied `logger` without binding it to the connection, and
does any planner read that feed as fact? Until that is answered, this is a
mechanism with no confirmed deployment.

## 8. Related work

- **Log notifications into model context.** A host feature proposal to surface
  `notifications/message` in the model's conversation, noting the injection risk,
  frames it as a feature rather than an advisory (OpenAI Codex issue #18056). A
  project audit found a log *tool* returning raw journal lines to the agent, so
  forged lines passed filters and became a persistent injection channel
  (MCP-SmartEdit issue #9). General MCP prompt-injection surveys (Willison, 2025;
  Tenable) cover untrusted text reaching the model. These establish the
  **sub-primitive** as prior art.
- **Unsolicited / ungated emission in practice.** A real server was reported
  emitting `notifications/message` without declaring the `logging` capability and
  before `initialize` (RoslynMcpServer issue #3080) — evidence the spec's opt-in
  gating is routinely violated.
- **Spec.** MCP logging utility defines `logger` as an optional server-supplied
  string; SEP-2577 deprecates the channel as of 2026-07-28 (supported under
  2025-11-25).
- **Gap.** None of the above describes the **cross-server attribution forgery** —
  a powerless server impersonating a sibling's `logger` namespace to launder an
  authoritative record into a decision. That join is this paper's contribution.

## 9. Ethics and responsible disclosure

All work is authorized research against a testbed the author built; nothing was
run against third-party systems. The lab binds to loopback only and uses
`LABCANARY-*` canary secrets so any leak is traceable to the lab. No shipping
product is named as vulnerable: §7 explicitly marks PCPF unconfirmed in the wild.
Should a real host later be shown to key logs on the unbound `logger` field and
read them as fact, disclosure to that vendor precedes any public claim.

## 10. Conclusion

MCP threat models draw the host→server arrow and, lately, the server→host
*request* arrow. They under-draw the server→host **push** arrow. Push-Channel
Provenance Forgery shows that an unsolicited log notification, attributed by a
field the sender controls, is enough for a powerless server to forge an authority
it was never granted — no call, no callback, no code execution. The honest
weight of the result is modest and bounded: a known injection sub-primitive, a
cross-server attribution-forgery mechanism we could not find named, a deprecated
channel that real implementations still accept, and a lab proof that is not yet a
field proof. The fix is cheap and general — authenticate provenance by
connection, keep logs out of decisions, fail closed on channels you cannot
attribute.

---

### References (as gathered in the 2026-11-24 prior-art sweep; see `PRIOR-ART.md`)

1. OpenAI Codex, "Surface MCP `notifications/message` to the model's
   conversation," issue #18056. https://github.com/openai/codex/issues/18056
2. MCP-SmartEdit, "Shared journal — log injection + payload exposure," issue #9.
   https://github.com/ERambler/MCP-SmartEdit/issues/9
3. RoslynMcpServer, "Server emits `notifications/message` without declaring the
   logging capability," issue #3080.
   https://github.com/JoshuaRamirez/RoslynMcpServer/issues/3080
4. Model Context Protocol — Logging utility (spec; `logger` optional
   server-supplied; SEP-2577 deprecation 2026-07-28).
   https://modelcontextprotocol.io/specification/draft/server/utilities/logging
5. S. Willison, "Model Context Protocol has prompt injection security problems,"
   2025. https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/
6. Tenable, "MCP Prompt Injection: Not Just For Evil."
   https://www.tenable.com/blog/mcp-prompt-injection-not-just-for-evil
