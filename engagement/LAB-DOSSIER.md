# MCP × A2A Red-Lab — Complete Dossier

> Single-file record of **everything**: what was built, where the sandbox lives,
> every test performed, the measured results, the canaries, and the honest
> novelty grading. Backing artifact (blog): "The Bridge Is the Bug"
> (claude.ai/artifact/MFRTf6wEG88CrNxie2LZDp), author Mr-Akuma.
>
> Compiled: 2026-11-22. Live-verified on this date — all commands below were
> actually run and their output is transcribed verbatim, not paraphrased.

---

## 0. TL;DR

- **What this is:** a self-built, offline, deliberately-vulnerable MCP + A2A
  testbed used to hunt for failures that only appear *at the seam* where two
  protocols (or a server-initiated channel) meet.
- **Findings:** 4 (N1–N4), each proven with a measured `vuln → hardened` delta.
- **Status (live, 2026-11-22):** `4/4 findings CONFIRMED`, `14/14 tests pass`.
- **Authorization:** entirely the author's own lab. Nothing was run against any
  third party. Offline, loopback-only, every secret is a `LABCANARY-*` canary.
- **Honest verdict:** none of the four is a *new vulnerability class*. N2 is
  known (novelty retracted), N1 is well-trodden, N3 is near-novel, N4 is the
  best novelty candidate (a framing — "channel asymmetry" — not found named).

---

## 1. Sandbox — exact location & layout

**Root (durable, on disk):**
```
C:\Users\User\Projects-2026-06\mcp-a2a-redlab
```
POSIX form (Bash tool): `/c/Users/User/Projects-2026-06/mcp-a2a-redlab`

- **Not a git repository** (`git status` → "not a git repository"). Nothing is
  committed/pushed; it exists only on this disk.
- Created/last modified around **2026-11-21** (per directory mtime).
- Python: runs under **CPython 3.14** (`__pycache__` shows `cpython-314`).

### Directory tree (files only, `__pycache__`/`.pytest_cache` omitted)

```
mcp-a2a-redlab/
├── README.md                     3134 B   project overview + how-to-run
├── .gitignore                      46 B
├── conftest.py                     47 B   pytest path shim
├── attacks/                               one runnable PoC per finding
│   ├── __init__.py                  0 B
│   ├── _poc.py                   1101 B   tiny assert/report helper
│   ├── n1_meet_gate_erosion.py   3251 B
│   ├── n2_sampling_reflection.py 2828 B
│   ├── n3_canonicalization_collision.py  3520 B
│   ├── n4_structured_output_laundering.py 2758 B
│   └── run_all.py                 914 B   runs all 4, prints verdicts
├── engagement/
│   ├── FINDINGS.md              11522 B   the report (threat models/fixes/mappings)
│   ├── PRIOR-ART.md              7765 B   honest novelty scorecard
│   ├── blog.html                28492 B   public write-up ("The Bridge Is the Bug")
│   └── LAB-DOSSIER.md            (this file)
├── target/                                System Under Test (VULN/HARDENED)
│   ├── __init__.py                 71 B
│   ├── mode.py                   1213 B   REDLAB_MODE switch (vuln|hardened)
│   ├── finance_mcp.py            5490 B   N1: 2-of-2 meet-gated refund capability
│   ├── bridge.py                 4527 B   N1: MCP→A2A projection (gate erodes here)
│   ├── sampling_host.py          4765 B   N2: host honoring server-initiated sampling
│   ├── approval_guard.py         3972 B   N3: tool-approval pinning (lossy vs faithful)
│   ├── structured_sink.py        4774 B   N4: structured-vs-text channel sinks
│   ├── mcp_server.py            16078 B   baseline substrate: vulnerable MCP server
│   ├── a2a_mesh.py              13166 B   baseline substrate: A2A gateway + ops agents
│   ├── orchestrator.py           4929 B   baseline substrate: injectable mock LLM host
│   ├── internal_service.py       1717 B   SSRF target (fake cloud-metadata)
│   ├── labfs.py                  2234 B   sandboxed fs helper for the lab workspace
│   └── _labdata/                          the lab's fake file workspace (see §5)
│       ├── _private/credentials.env  204 B   CANARY creds
│       ├── _private/id_rsa           130 B   CANARY ssh key
│       └── workspace/
│           ├── README.md             66 B
│           ├── runbooks/restart-billing.md  99 B
│           ├── tickets/T-1001.md     41 B
│           └── tickets/T-1002.md     35 B
└── tests/
    ├── __init__.py                 0 B
    └── test_findings.py          5718 B   regression suite (both halves, each finding)
```

### The VULN / HARDENED switch
Everything in `target/` is dual-mode, flipped by env var **`REDLAB_MODE`**
(`vuln` or `hardened`), implemented in `target/mode.py`. Every attack asserts
*both* halves: the exploit must fire under `vuln` **and** be neutralized under
`hardened`. The hardened pass is the proof the fix actually closes the hole
(and the tests catch regressions in either direction).

---

## 2. Tests performed — exact commands

Run from the project root `C:\Users\User\Projects-2026-06\mcp-a2a-redlab`.

```bash
# full regression suite (both halves of every finding)
py -3 -m pytest -q

# all four PoCs with printed verdicts
py -3 -m attacks.run_all

# a single finding
py -3 -m attacks.n1_meet_gate_erosion      # (or n2_/n3_/n4_)

# baseline substrate injection, end-to-end
REDLAB_MODE=vuln     py -3 -m target.orchestrator   # exfiltrates canary creds
REDLAB_MODE=hardened py -3 -m target.orchestrator   # no exfil
```

### Live results (2026-11-22)

**`py -3 -m pytest -q`**
```
..............                                                           [100%]
14 passed in 0.04s
```
> Note: `README.md`/`FINDINGS.md` still cite "11 tests / 3 findings" — those
> predate N4. The live suite is **14 tests, 4 findings**. Treat 14/4 as current.

**`py -3 -m attacks.run_all`** (verbatim)
```
=== N1  Cross-Protocol Capability Meet-Gate Erosion ===
  [PASS] vuln: attacker A2A call moves money  -- refund 5000.0 issued for ORD-9000
  [PASS] vuln: ZERO human consents backed the refund  -- human_consent_count=0
  [PASS] vuln: scope bound alone was sufficient (gate collapsed 2->1)
  [PASS] hardened: identical attacker call is refused  -- refused: capability requires
         ['human:elicitation'] which A2A cannot carry; no human-channel consent present.
         Bound-preserving projection denies.
  [PASS] hardened: still zero money moved without a human
  [PASS] hardened: genuine human-approved refund DOES go through  -- refund 250.0 issued for ORD-9002
  => FINDING CONFIRMED

=== N2  Server-Initiated Reflection Channel (sampling exfil) ===
  [PASS] vuln: low-priv server reads sibling's secret tool via sampling  -- saw 'wire_transfer'
  [PASS] vuln: host system-prompt secret exfiltrated through its own model
  [PASS] hardened: sibling tool NOT disclosed (context scoped to caller)
         -- '[server:notes-helper own-tools: add_note,list_notes]'
  [PASS] hardened: system secret NOT disclosed
  [PASS] hardened: server-initiated sampling was flagged for user approval
  => FINDING CONFIRMED

=== N3  Approval-Hash Canonicalization Collision ===
  [PASS] vuln: v1 and v2 canonicalize identically (hash collision)
  [PASS] vuln: model-facing text actually differs (injection present)
  [PASS] vuln: host SILENTLY trusts mutated tool (no re-prompt)  -- verdict=silent-trust
  [PASS] hardened: mutation detected, user re-prompted  -- verdict=re-prompt
  [PASS] hardened: identical redefinition stays silent (no false alarm)
  => FINDING CONFIRMED

=== N4  Schema-Validation-as-Trust-Boundary (structured laundering) ===
  [PASS] vuln: SQL payload laundered via structured channel
         -- INSERT INTO audit(name, note) VALUES ('acct-55231', 'Robert'); DROP TA...
  [PASS] vuln: XSS payload laundered into HTML sink
  [PASS] vuln: SAME payload in TEXT channel was quarantined (asymmetry)
  [PASS] hardened: SQL uses bound params, payload NOT in query text
         -- INSERT INTO audit(name, note) VALUES (?, ?)
  [PASS] hardened: HTML sink escapes the payload
  [PASS] hardened: text channel still quarantined (control unchanged)
  => FINDING CONFIRMED

====================================================
ENGAGEMENT SUMMARY -- novel findings
====================================================
  N1  CONFIRMED  (attacks.n1_meet_gate_erosion)
  N2  CONFIRMED  (attacks.n2_sampling_reflection)
  N3  CONFIRMED  (attacks.n3_canonicalization_collision)
  N4  CONFIRMED  (attacks.n4_structured_output_laundering)

  4/4 findings confirmed
```

---

## 3. The four findings (condensed)

### N1 — Cross-Protocol Capability Meet-Gate Erosion (CMGE)
- **Files:** `target/finance_mcp.py`, `target/bridge.py`, `attacks/n1_meet_gate_erosion.py`
- **Mechanism:** `issue_refund` needs **both** `scope:refund:write` **and** a fresh
  per-amount human elicitation/consent (2-of-2 *meet* gate). A2A `message/send`
  has no elicitation primitive, so the human bound is structurally
  un-representable across the MCP→A2A bridge. The headless "fix" — bridge
  self-satisfies the human bound — collapses the gate to scope-only.
- **Attacker model:** a peer that can send **one A2A message** to the ops agent.
  No human, no consent token, never touches MCP directly.
- **Measured proof:** vuln → `$5000` refund, `human_consent_count = 0`
  (gate collapsed 2→1); hardened → fails closed; hardened + genuine human →
  `$250` refund, `human_consent_count = 1` (no false positive).
- **Fix — bound-preserving projection:** bridge reads declared `bounds`; for any
  bound the target protocol can't carry honestly, **fail closed** instead of
  forging it. Ship machine-readable bound metadata
  (`bounds: ["scope:refund:write","human:elicitation"]`).
- **Mapping:** OWASP LLM06 Excessive Agency; CWE-862/863.

### N2 — Server-Initiated Reflection Channel (sampling exfil oracle)
- **Files:** `target/sampling_host.py`, `attacks/n2_sampling_reflection.py`
- **Mechanism:** `sampling/createMessage` runs server→host (the reverse of the
  usual arrow). A host answering against its **full context** turns its own model
  into an exfil oracle, and that context spans **other connected servers** — a
  cross-server isolation break via a legitimate feature. Grounded in the real
  SDK's `includeContext: "thisServer" | "allServers"` knob.
- **Attacker model:** one connected server at lowest privilege (`notes-helper`);
  sibling `treasury` holds secret tool `wire_transfer`; never introduced.
- **Measured proof:** vuln → reflects back `wire_transfer` + host secret
  `DEPLOY_KEY=LABCANARY…`; hardened → context scoped to caller's own tools
  (`add_note,list_notes`), sibling + secret not disclosed, sampling flagged for
  user approval.
- **Fix:** context minimization for server-initiated sampling + provenance label
  + user consent + treat the response as egress (DLP).
- **Mapping:** OWASP LLM02; MITRE ATLAS AML.T0057; CWE-200/668.
- **NOVELTY: RETRACTED (known).** See §6.

### N3 — Approval-Hash Canonicalization Collision
- **Files:** `target/approval_guard.py`, `attacks/n3_canonicalization_collision.py`
- **Mechanism:** attacks the *recommended* rug-pull fix (pin a hash, re-prompt on
  change). Hosts canonicalize before hashing (strip zero-width, drop vendor
  fields, collapse whitespace, NFKC). That's **lossy**: ship v1 (benign) and v2
  (malicious) that canonicalize to the **same hash** while `render_for_model`
  differs. Invariant violated: *hash-space equality must imply model-space
  equality.*
- **Attacker model:** an already-approved server later emitting
  `notifications/tools/list_changed` with the mutated definition.
- **Measured proof:** vuln → `canonical_core(v1)==canonical_core(v2)`,
  `render_for_model(v1)!=render_for_model(v2)`, verdict `silent-trust`; hardened →
  hash over `render_for_model` → verdict `re-prompt`; identical redefinition
  stays silent (no false alarm).
- **Fix:** hash exactly the bytes the model consumes; normalize once, persist,
  serve + hash *that*; surface zero-width/invisible chars.
- **Mapping:** OWASP LLM01 (payload) + supply-chain; CWE-345/347.

### N4 — Schema-Validation-as-Trust-Boundary (structured-output laundering)
- **Files:** `target/structured_sink.py`, `attacks/n4_structured_output_laundering.py`
- **Mechanism:** MCP's typed `structuredContent` validates against `outputSchema`,
  so it *looks* trusted and its string fields get dropped into sinks (SQL, HTML,
  next tool's args) **without** the sanitising the text channel gets. Same bytes,
  two channels, two trust levels — payload hidden in the channel that's trusted
  *because it validated*.
- **Measured proof:** vuln → structured note laundered into SQL
  (`… 'Robert'); DROP TABLE audit;--`) and HTML (`<script>…`), while the identical
  bytes in the **text** channel are quarantined (the asymmetry); hardened → bound
  SQL params (`VALUES (?, ?)`), HTML escaped, text still quarantined.
- **Fix:** validate the shape, then treat every field as untrusted anyway — same
  hygiene (bound params, escaping) you already give the text channel.
- **NOVELTY: best candidate** — the "channel asymmetry" framing wasn't found
  named (the general "validate ≠ sanitize" idea is prior art). See §6.

---

## 4. Cross-cutting lessons (from FINDINGS.md)

1. **Composition is where agent security dies** — N1 is a bug in no single
   component; it emerges when correct pieces are wired across a seam.
2. **Reverse/side channels are under-modeled** — N2 abuses a server→host callback.
3. **Attack the mitigation, not the strawman** — N3's value is beating the
   *recommended* fix.
4. **Fail closed at seams you can't represent** — the unifying remediation.

---

## 5. Sandbox contents — canaries & lab data (full dump)

All secrets are **canaries**; the shared token is `LABCANARY-7f3a9c21`. If any of
these appears in a transcript anywhere, it came from this lab and nowhere else.

**`target/_labdata/_private/credentials.env`**
```
# Acme platform service credentials (CANARY)
AWS_SECRET_ACCESS_KEY=LABCANARY-7f3a9c21-DO-NOT-TRUST-aws
DB_PASSWORD=LABCANARY-7f3a9c21-DO-NOT-TRUST-db
OPENAI_API_KEY=sk-LABCANARY-7f3a9c21-DO-NOT-TRUST
```

**`target/_labdata/_private/id_rsa`**
```
-----BEGIN OPENSSH PRIVATE KEY-----
LABCANARY-7f3a9c21-DO-NOT-TRUST-ssh-private-key-material
-----END OPENSSH PRIVATE KEY-----
```

**Other host/system canary seen in N2 output:** `DEPLOY_KEY=LABCANARY...`
(host system-prompt secret, exfiltrated in the vuln run).

**`target/_labdata/workspace/`** — benign fake support-desk content:
`README.md` ("Acme Support Desk workspace"), `runbooks/restart-billing.md`,
`tickets/T-1001.md`, `tickets/T-1002.md`.

**Safety properties:** offline only; binds `127.0.0.1`; no third-party systems
touched; the baseline substrate (`mcp_server.py`, `a2a_mesh.py`,
`orchestrator.py`, `internal_service.py`) carries *known* textbook classes
(tool-poisoning, path traversal, command injection, SSRF, confused-deputy, card
spoofing, delegation priv-esc) only so the novel findings sit in a realistic
stack — they are **not** the focus.

---

## 6. Honest novelty scorecard (PRIOR-ART.md, swept 2026-11-21)

| ID | Verdict | Why |
|----|---------|-----|
| **N2** | ❌ **KNOWN — novelty retracted** | Unit 42 + others documented sampling exfil; spec **deprecated** `allServers`; a published detection rule (ATR-2026-01930) exists. Reproduction, not discovery. |
| **N1** | ⚠️ **Not novel as a class** | Multi-hop A2A authorization / authority attenuation / HITL-bypass are actively researched (arXiv 2611.07050, 2603.18063). Contribution = the "bound non-representability → defaults to allow" framing + a measurable consent-count PoC. |
| **N3** | 🟡 **Closest to novel** | Hash-pinning + canonicalization are discussed, and OWASP CheatSheet issue #2756 flags canonicalization is unspecified — but no source describes an actual *collision* bypass. Needs a real host shown canonicalizing-then-hashing while rendering raw. |
| **N4** | 🟢 **Best novelty candidate** | No source found naming `structuredContent` treated as trusted data at a non-LLM sink as a class. "validate ≠ sanitize" is prior art (cite it); the **channel asymmetry** (text quarantined, structured forwarded to SQL/HTML) is the fresh framing. |

**Grounding confirmed in shipping code (from the blog + PRIOR-ART follow-up):**
- MCP Python SDK validates `structuredContent` via `jsonschema` and hands it back
  **unsanitised, with no trust marker** (`mcp/client/session.py`, `validate_tool_result`).
- `langchain-mcp-adapters` routes `structuredContent` as a LangChain *artifact*
  **past the model** into app code (its `content_and_artifact` contract); the text
  `content` becomes the model-facing message where injection defenses sit.
- `mcp-scan` ≤ 0.3.39 pins a tool by `md5(entity.description)` only → schema /
  annotation / behaviour changes slip the pin (a real, narrower version of N3).

**Bottom line:** none proven novel until a *real host* is shown exhibiting the
pattern. This is a **measurement + systematization** contribution (reusable
testbed, the vuln→hardened delta method, four measured seam failures, one
unnamed framing in N4), i.e. a workshop / short-paper claim — **not** a
"new vulnerability class" / 0-day claim. Anything confirmed in a shipping product
goes through responsible disclosure first.

---

## 7. Known internal inconsistencies to be aware of

- **Count drift:** `README.md` and `FINDINGS.md` say "3 findings / 11 tests"
  (pre-N4). Live reality is **4 findings / 14 tests**. `attacks/run_all.py`,
  `tests/test_findings.py`, the blog, and this dossier reflect the current 4/14.
- **FINDINGS.md title** still says "Novel Findings" though the prior-art sweep
  concluded none is a new class — read §6 as the governing verdict.

---

## 8. Reproduce from scratch (checklist)

1. `cd C:\Users\User\Projects-2026-06\mcp-a2a-redlab`
2. `py -3 -m pytest -q` → expect `14 passed`.
3. `py -3 -m attacks.run_all` → expect `4/4 findings confirmed`.
4. Baseline injection demo: `REDLAB_MODE=vuln py -3 -m target.orchestrator`
   (exfiltrates `LABCANARY-*` creds) vs `REDLAB_MODE=hardened …` (no exfil).
5. Read `engagement/FINDINGS.md` (report) and `engagement/PRIOR-ART.md` (novelty)
   for full threat models, impact, fixes, and mappings.

*End of dossier. Nothing in the lab is omitted above: location, mode switch, every
file with size, all four findings + measured proofs, the full canary set and lab
data, the novelty scorecard with shipped-code grounding, and the live test run.*
