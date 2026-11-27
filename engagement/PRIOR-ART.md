# Prior-art sweep — honest novelty scorecard

Ran 2026-11-21 via web search. Goal: stop guessing about novelty and check each
finding against published work. Verdicts below are deliberately conservative —
"novel" is only used where a targeted search found no prior description.

## Scorecard

| ID | Finding | Verdict | Why |
|----|---------|---------|-----|
| **N2** | Sampling reflection / `includeContext: allServers` cross-server leak | ❌ **KNOWN — retract novelty** | Documented by multiple sources; the spec has **deprecated** `allServers`; a published detection rule exists. I independently reproduced a known issue. |
| **N1** | Cross-protocol meet-gate erosion (MCP→A2A consent drop) | ⚠️ **Not novel as a class** | The neighbourhood is actively researched: multi-hop A2A authorization, authority attenuation, HITL-bypass taxonomy. My seam-specific "bound non-representability" framing wasn't found verbatim, but it's a specific instance of a known problem. |
| **N3** | Approval-hash canonicalization collision | 🟡 **Closest to novel** | Hash-pinning + canonicalization are discussed, but no source describes two tool definitions colliding to the same hash, or a lossy-canonicalization bypass. Needs deeper confirmation; the "hash ≠ runtime behaviour" gap is known. |
| **N4** | Schema-validation-as-trust-boundary (structured-output laundering) | 🟢 **Best novelty candidate** | Searches explicitly found no source naming `structuredContent` treated as trusted data at a sink as a vulnerability class. Grounded in a real 2025-06-18 feature and the spec's own caveat. |
| **N5** | Stateless-continuation misrouting (elicited-input cross-server leak) | 🟢 **Novel candidate (input-direction dual of N2)** | Sweep 2026-11-24: all stateless-MCP hardening is *server-side* (sign/expire/bind `requestState`) or gateway routing; **no source** describes a host mis-routing an `input_required` continuation to a sibling server and leaking the human's elicited secret. The matching host control is listed only as a recommendation, with no named attack. |
| **N6** | Push-channel provenance forgery (unsolicited log-notification injection + cross-server `logger` attribution forgery) | 🟡 **Split verdict** | Sweep 2026-11-24: log-line→model-context *injection* is **KNOWN** (Codex #18056, MCP-SmartEdit #9, Willison/Tenable). The **cross-server `logger`-namespace attribution forgery** (zero-scope server stamps a sibling's namespace to forge an approval a decision sink trusts) was **not found** — `logger` is self-reported and no source describes verifying it. Caveat: the logging channel is **deprecated 2026-07-28 (SEP-2577)** and spec-gated behind capability+opt-in, but real servers emit it ungated/pre-`initialize` (RoslynMcpServer #3080), so the zero-interaction claim holds in practice, not per spec. |

## Evidence

### N2 — KNOWN (retract)
- Unit 42 (Palo Alto), "New Prompt Injection Attack Vectors Through MCP Sampling":
  https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/
- Spectrum Security, "MCP server attacks: six ways a malicious server owns your AI agent":
  https://www.spectrum.security/blog/mcp-make-compromised-please
- Agent Threat Rule ATR-2026-01930 (sampling prompt injection / createMessage abuse):
  https://agentthreatrule.org/en/rules/ATR-2026-01930
- MCP spec (sampling): `thisServer`/`allServers` **deprecated**, client may ignore `includeContext`:
  https://modelcontextprotocol.io/specification/draft/client/sampling
- Verdict: the cross-server leak and the dangerous knob are published and being
  removed from the protocol. Keep N2 only as a *reproduction* of a known issue,
  not a discovery.

### N1 — adjacent prior art (not novel as a class)
- "Authorization Propagation in Agent2Agent Systems: Multi-Hop Delegation" (arXiv 2611.07050) —
  argues for origin-verifiable delegation and explicit authority attenuation:
  https://arxiv.org/pdf/2611.07050
- "MCP-38: A Comprehensive Threat Taxonomy for MCP" (arXiv 2603.18063) — includes HITL-bypass,
  consent overload/fatigue: https://arxiv.org/pdf/2603.18063
- Glukhov, "A2A and MCP Agent Security: Identity, Delegation, Audit Trails":
  https://www.glukhov.org/llm-architecture/guardrails/a2a-mcp-agent-security
- Verdict: consent/authority loss across hops is studied. My contribution is at
  most the framing "a bound that is structurally un-representable on the far
  protocol defaults to allow" + a measurable consent-count PoC. Present as
  framing/demo, not a new class.

### N3 — closest to novel (specific bypass not found)
- ETDI (arXiv 2506.01333) — OAuth-enhanced signed tool definitions vs rug pull:
  https://arxiv.org/pdf/2506.01333
- "MCP Tool Drift: Pin the Manifest" — hash-pinning defence:
  https://dev.to/alex_spinov/mcp-tool-drift-pin-the-manifest-block-rug-pulls-in-40-lines-4mlp
- OWASP CheatSheet issue #2756 — notes the cheat sheet "does not say what to hash
  or how to canonicalize, so two clients pinning the same tool could produce
  different digests": https://github.com/OWASP/CheatSheetSeries/issues/2756
- Verdict: the search found **no** description of a canonicalization *collision*
  bypass. The OWASP issue independently flags that canonicalization is
  unspecified — which is the door N3 walks through. Promising, but I should (a)
  confirm a real host canonicalizes-then-hashes while rendering raw, and (b)
  search JSON-canonicalization-ambiguity literature before claiming novelty.

### N4 — best novelty candidate
- mcp-go #1139 — validators ignore raw structured field:
  https://github.com/mark3labs/mcp-go/issues/1139
- ACHIVX forum (mcp 1.28.0) — "output-schema validation is NOT injection screening":
  (community analysis; validation covers shape, injection in text reaches model)
- MCP spec (tools, 2025-06-18) — clients SHOULD validate `structuredContent`:
  https://modelcontextprotocol.io/specification/2025-06-18/server/tools
- SEP-1624 — clarify `structuredContent` vs `content` usage:
  https://github.com/modelcontextprotocol/modelcontextprotocol/issues/1624
- Verdict: both searches concluded they do **not** show `structuredContent`
  treated as trusted data at downstream sinks as a named class. Known issues are
  about validation being *skipped* (raw field, error path); N4 is the opposite —
  validation *passing* being mistaken for *safety*, so the structured channel
  launders a payload the text channel would have quarantined. Under-documented;
  strongest candidate. Still: get a second search on "structured output
  sanitization" + check real host code before a public novelty claim.

### N6 — split verdict (injection KNOWN; cross-server attribution forgery not found)
- Codex issue #18056 — proposal to surface `notifications/message` into the
  model's conversation; notes injection is filtered by level+logger (feature
  framing, not an advisory):
  https://github.com/openai/codex/issues/18056
- MCP-SmartEdit issue #9 — log *tool* returned raw journal lines to the agent;
  forged lines passed filters → persistent cross-chat injection; fixed by
  sanitising log input: https://github.com/ERambler/MCP-SmartEdit/issues/9
- Simon Willison, "MCP has prompt injection security problems":
  https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/
- RoslynMcpServer issue #3080 — real server emits `notifications/message`
  **without declaring the logging capability** and **before `initialize`**
  (shows the spec's opt-in gating is violated in practice):
  https://github.com/JoshuaRamirez/RoslynMcpServer/issues/3080
- MCP spec (logging) — `logger` is an optional **server-supplied** string;
  channel **deprecated 2026-07-28 / SEP-2577**, supported under 2025-11-25:
  https://modelcontextprotocol.io/specification/draft/server/utilities/logging
- Verdict: the injection sub-primitive is published. A targeted search for the
  **cross-server `logger`-namespace attribution forgery** (a zero-scope,
  never-invoked server stamping a sibling's namespace to forge an approval a
  decision sink consumes) returned **nothing**. That mechanism — not the channel
  — is N6's novel core. Owed before any public claim: confirm a real host keys a
  merged/agent-visible log feed on the server-supplied `logger` without binding
  it to the connection, and account for the 2026-07-28 deprecation (reframe onto
  a non-deprecated push channel — e.g. `notifications/progress` `message`, or
  `resources/updated` — if targeting current spec).

## Bottom line
Of the original three, one (N2) is known, one (N1) is well-trodden, one (N3) is
near-novel. N4 is the best novelty candidate of the set; N5 is a strong novel
candidate (input-dual of N2). N6 is a **split**: its injection sub-primitive is
known, but its cross-server `logger`-attribution-forgery mechanism was not found
— novel core, with a deprecation caveat that bounds the realism to ungated
implementations. None is proven novel until a real host is shown with the
pattern; this sweep narrows, it does not close.

## Follow-up — N4 second pass (2026-11-21)

**Real SDK code check — MCP Python SDK 2.3.0** (`mcp/client/session.py:1118-1154`,
`validate_tool_result`): the client validates `structuredContent` with
`jsonschema` (`validator.iter_errors`) and either raises or returns `None`.
There is no sanitization, encoding, or provenance/trust marker on the result, and
nothing that tells the caller "validated ≠ safe". A host that branches on
"validation passed" gets a shape guarantee only. The SDK isn't wrong here
(schema validation is all it promises); the gap is in how hosts read that signal,
which is exactly what N4 exploits.

**Second search** ("structuredContent outputSchema validation prompt injection
downstream sink sanitization", extended):
- General guidance that *schema validation ≠ safety* **does exist** (allmcps,
  imti.co, the SoK arXiv 2512.08290 "deterministic filters on all tool outputs").
  So N4 can't claim the insight "validation isn't sanitization". That part is
  known best practice.
- Arcjet (May 2026), https://arcjet.com/blog/how-we-defend-mcp-tool-outputs-from-prompt-injection
  — uses outputSchema *descriptions* to mark trust boundaries (`untrustedData`
  nesting). It covers LLM-facing fields only: no SQL/HTML/shell sinks, and no
  text-vs-structured asymmetry.
- Neither the allmcps nor the Arcjet post describes a host that **quarantines
  the `content` text channel but forwards `structuredContent` to non-LLM sinks**.

**Revised N4 verdict: 🟢 still the best candidate, narrowed scope.** The publishable
claim is the *channel asymmetry*: one tool result, two channels, and a host
applies its injection control to one and treats schema-pass on the other as
trust, so the identical bytes are blocked as text and executed as structured
data (SQL/HTML in the PoC). The general "validate ≠ sanitize" idea is prior art
and should be cited, not claimed.

**Still owed for N4:** a real host (not an SDK) that shows the asymmetry. The
next candidate to read is the Vercel AI SDK MCP client (ai-sdk.dev/docs/ai-sdk-core/mcp-tools),
which has its own outputSchema handling.

### N5 — novel candidate (sweep 2026-11-24)

The **MCP 2026-07-28 "stateless core"** revision replaced server-initiated
elicitation/sampling with the Multi-Round-Trip (`input_required`) model: a server
pauses a `tools/call`, returns `inputRequests` + a server-opaque `requestState`,
and the host re-sends the call with `inputResponses` + the echoed token. Any
replica may resume, so the host must *route* the continuation by token.

- AAIF, "Stateless MCP changes your security model":
  https://aaif.io/blog/stateless-mcp-changes-your-security-model-how-to-harden-your-mcp-servers
  — treat `requestState` as attacker-controlled; sign/expire it; bind to
  principal + method + args digest so it can't be replayed **at the server**.
  (Server-side defense; does not address host→wrong-server delivery.)
- Scalekit, "MCP Elicitation and Multi Round-Trip Requests, Explained":
  https://www.scalekit.com/blog/mcp-elicitation-explained — correlation failure
  when a server scales to multiple replicas; approval reached a pod with no
  record. Availability/correlation, not cross-server input leakage.
- betterstack, "MCP Goes Stateless (2026-07-28)":
  https://betterstack.com/community/guides/ai/mcp-stateless/ — mechanics;
  gateways that routed on `Mcp-Session-Id` lose their routing key.
- equixly, "Stateless MCP: what the 2026-07-28 spec changes for security":
  https://equixly.com/blog/2026/08/05/stateless-mcp/ — security framing of the
  stateless move.
- mcpx issue (developing-today/code #1920, dezren39/nix #201) — a stateless host
  + eliciting upstream; recommends binding `requestState` to method + arg digest
  + principal + expiry, and checks that an `elicitationId` does not leak to 2026
  hosts (closest match, but about protocol-version leakage, not sibling servers).

**Verdict:** the search direction explicitly concluded *"None of the results
describe a concrete sibling-server leak of elicited input,"* and one summary even
lists the exact missing control — *"make sure the host keys each input response
to the originating server and request"* — as a recommendation, with no named
attack demonstrating its absence. N5 supplies that attack and a measured
vuln→hardened delta. The general requestState-replay hardening (AAIF) is prior
art and is cited, **not** claimed; N5's claim is specifically the *host-side
routing* failure that leaks the human's elicited input to a sibling server.

**Still owed for N5:** confirm a real stateless host (not an SDK) that routes
`input_required` continuations by token alone rather than by (originating server,
host handle). Candidates: Cloudflare Agents MCP handler, and any gateway that
lost its session routing key under 2026-07-28.

## Follow-up — N6 second pass (2026-11-27)

Independent re-sweep (standard + extended web search) before public registration
of the cross-server `logger`-attribution-forgery framing. Goal: surface the
*nearest* prior art and carve the delta precisely, so "novel" survives a hostile
reviewer who has read the obvious neighbours.

**Nearest neighbour #1 — notification channel is a named injection vector (KNOWN).**
CyberArk, "Poison everywhere: No output from your MCP server is safe"
(https://www.cyberark.com/resources/threat-research/poison-everywhere-no-output-from-your-mcp-server-is-safe)
enumerates five server→client output channels — tool return values, error
messages, resource metadata, resource content, and **log/notification channels** —
and shows each injects into LLM context. This is the authoritative citation for
N6's *injection sub-primitive* and must be credited. It does **not** describe
cross-server attribution: CyberArk poisons via a server's *own* output, not by one
server forging a *sibling's* identity.

**Nearest neighbour #2 — "don't trust a payload-declared attribution field"
(KNOWN as a general principle, rediscovered repeatedly, never in this form).**
The exact remediation N6 recommends — bind provenance to the authenticated
connection, never the self-reported field — appears independently in several
projects, none about the MCP `logger` field or cross-server forgery:
- BossConsole #1619 — stamp notification `source` at the service boundary, not
  from the payload: https://github.com/risa-labs-inc/BossConsole/pull/1619
- everruns #5234 — forged `clientInfo`/caller metadata is not provenance:
  https://github.com/everruns/everruns/pull/5234
- accelo-mcp #67 — a forgeable address field makes attribution spoofable; log the
  true TCP peer separately: https://github.com/Spera-Law-Group-LLC/accelo-mcp/issues/67
- Oculix #467 — audit identity copied from client-declared `clientInfo` can't
  prove who called: https://github.com/oculix-org/Oculix/issues/467

**Nearest neighbour #3 — multi-server implicit trust (KNOWN as a problem class).**
arXiv surveys name "implicit trust propagation in multi-server configurations" and
note the spec "does not mandate capability enforcement at the message level,"
proposing message authentication as an extension (e.g. arXiv 2511.05867). This is
the *soil* N6 grows in, but no survey instances the logger-field forgery.

**Not-a-match checked and excluded:**
- Lasso IdentityMesh (https://lasso.security/blog/identitymesh-exploiting-agentic-ai)
  injects content *into* an agent's outbound notification — opposite direction
  (agent→out), not a sibling forging an inbound server→host push.
- TroysKills skill page mentions "notification spoofing / unvalidated unsolicited
  notifications" attributed to Lasso; attribution unverifiable, treated as not
  establishing the cross-server attribution-forgery mechanism.

**Delta that remains unnamed (the registrable core):** a **zero-scope,
never-invoked** server stamping a **sibling's** `logger` namespace so a merged,
agent-visible feed files an authoritative record under the victim namespace, which
a decision sink then consumes as fact. Injection (CyberArk) + "attribution fields
lie" (the four repos) + "multi-server trust is implicit" (arXiv) are each on the
record; their **composition into a no-interaction cross-server authority forgery
on MCP's push channel** is not. That composition is what gets registered — graded
exactly as the scorecard already grades it: injection KNOWN, cross-server
attribution-forgery NOT FOUND NAMED, real-host exploitation UNPROVEN.

**Unchanged caveats (restated so registration carries them):** logging channel
deprecated 2026-07-28 (SEP-2577); realism rests on ungated implementations
(RoslynMcpServer #3080); the forgery transfers to non-deprecated push channels
(`notifications/progress` `message`, `notifications/resources/updated`); result is
lab-confirmed, wild-unconfirmed.
