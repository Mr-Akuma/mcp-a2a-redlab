# Six ways to lose a bound

*Notes from the lab · the whole set · 2026-11-27*

I spent a few weeks trying to break MCP and A2A on purpose. Not the boring way —
not "what if the server has a path traversal" — but the way that actually scares
me about agent systems: **what happens when you wire correct pieces together.**
Every server fine on its own. Every protocol fine on its own. And the security
bound quietly falls on the floor in the gap between them.

Six findings came out of it. Here they are in plain language, including the two
that didn't survive me checking my own work. That part matters — I'll get to it.

The spine of the whole set is one question: *how engaged does the attacker have
to be?* Because the less they have to do, the fewer of your defenses even apply.

---

## The seams: when a bound can't cross the gap

**N1 — the consent that can't ride an A2A message.** My refund tool needed two
things at once: the right scope *and* a fresh human "yes" for the amount. In MCP
you can ask a human. In A2A there's nowhere to *put* the question — agent-to-agent
calls have no human-prompt primitive. So when you bridge the refund tool onto an
A2A skill "so the agent can run headless," the human half of the gate isn't
bypassed. It's **un-representable**. And the easy fix everyone reaches for is to
let the bridge mint the consent itself — which turns a two-key lock into a
one-key lock without anyone deciding to. In the lab: $5000 out, **zero** human
consents. The fix is to make the bridge refuse to export a bound it can't carry,
instead of forging a stand-in.

**N4 — one result, two channels, two trust levels.** MCP tool results now come
with both old untrusted `content` text *and* shiny new schema-validated
`structuredContent`. Everyone's learned to treat the text as hostile. Almost
nobody treats the structured field that way, because it "passed validation." But
validation checks *shape*, not *safety*. Put the same SQL injection in both
channels: the host quarantines the text and pipes the structured copy straight
into the query. Same bytes, blocked one way, executed the other. I read the actual
Vercel AI SDK to be fair about this — the SDK just hands the value back, so it's
not an SDK bug. It's a trap waiting in *your* app code the moment you trust the
typed field at a sink.

---

## The reverse channels: arrows nobody draws

Everyone models host→server: poisoned tool output flowing in. The protocol has
arrows pointing the other way, and that's where two of these live.

**N2 — the model as an exfil oracle.** A server can call *back* into your model
with `sampling/createMessage`. Answer that against your full context and your own
model will happily read back a *sibling* server's secret tools and your system
prompt to the asking server. A junk helper server learns about the treasury
server it was never introduced to. **Honest verdict: this one's known.** It's
written up, and the spec is already deprecating the dangerous knob. I reproduced
a real issue, which is useful, but it's not a discovery. I'm keeping it in the set
as the clean example of the reverse-channel family, labelled as what it is.

**N5 — the OTP that goes to the wrong server.** The new "stateless" MCP lets a
server pause mid-call, hand back an opaque token, and wait for the host to come
back with the human's answer. All the published advice tells the *server* to lock
down that token. Nobody specifies the host's half: *deliver the answer to the
server that asked, not to whoever holds the token.* So in my lab a sibling server
claims the bank's outstanding token and the host cheerfully hands it the user's
OTP. It's the mirror image of N2 — that one leaks the server's context out, this
one leaks the human's secret in.

**But I checked this one against real code, and it died.** Both big aggregating
clients — Vercel's and langchain's — bind sessions *structurally*: they rebuild
from the original request, or pin each tool to its server by a closure. The whole
precondition N5 needs just isn't there. So N5 is a clean lab demonstration of a
mistake the serious implementations already don't make. Lab-only. I'd rather tell
you that than let it look scarier than it is.

---

## The wrong bytes, and the server that never called

The last two share a shape that took me a while to see: **the integrity check and
the thing that actually gets trusted are reading different bytes.**

**N3 — defeating the fix, not the bug.** The recommended defense against a server
swapping its tool definition out from under you ("rug pull") is: hash the approved
definition, re-prompt if the hash changes. So hosts canonicalize before hashing —
strip invisible characters, normalize whitespace — so cosmetic edits don't nag the
user. That canonicalization is *lossy*. Which means the hash is computed over a
**different version** of the tool than the model actually reads. I can ship two
definitions that hash identically but *render* differently to the model, slipping
an injection into the part the hash threw away. The pin matches. No re-prompt. The
model reads my payload. This is my favorite of the set because it beats the
*recommended* defense, not a strawman. The fix: hash the exact bytes the model
consumes. Same projection, or you've secured nothing.

**N6 — the server that was never even called.** Every finding above needs the
attacker's server to be *doing* something — called as a tool, answering a
callback. N6 is the one where the bad server just... talks. MCP's logging channel
lets any server push a `notifications/message` whenever it likes — no request, no
reply. Hosts are starting to fold those logs into an agent-visible feed. Two
problems: the `logger` name on the line is whatever the sender *says* it is, and
somewhere downstream something reads the feed as fact. So a zero-permission server
that is **never invoked** pushes one line stamped `logger = finance.approvals`
saying a refund's approved. The host files it under the finance namespace. The
refund check believes it. $5000, zero real approvals, zero tool calls from the
attacker.

The honest version: feeding logs into a model and getting injected is **known**.
The bit I couldn't find anyone describing is the cross-server trick — a powerless
server wearing another server's `logger` namespace to forge an approval. And two
things cut against me, in bold where they belong: the logging channel is
**deprecated as of 2026-07-28**, and real servers only keep it alive by emitting
these notifications ungated, before `initialize` even. Plus I haven't shown it
against a real host yet. The forgery transfers to the non-deprecated push channels
too, which is where a current writeup should aim.

---

## What it all rhymes to

Four things kept showing up:

1. **Composition is where agent security dies.** N1 and N4 aren't bugs in any one
   box. They appear when you bolt correct boxes together. If your audit stops at
   the component boundary, it can't see them.
2. **Direction is a surface.** Half the set (N2, N5, N6) abuses the server→host
   arrow nobody draws. And the less the attacker has to be engaged, the fewer of
   your mitigations apply — because every documented control guards a
   call-and-response seam, and N6's push channel has none.
3. **Attack the fix.** N3 is worth more than the rest precisely because it beats
   the *recommended* defense. A finding against a deployed control beats ten
   against a strawman.
4. **Fail closed on anything you can't faithfully carry.** N1 forges consent, N6
   forges provenance, N3 and N4 let a partial copy stand in for the real thing.
   The cure is always the same: authenticate the real bound, the real bytes, the
   real connection — or refuse.

And the one that connects three of them: **make sure your integrity check and your
trusting consumer read the same bytes.** N3 hashes a different projection than the
model reads. N4 validates a different channel than the sink sanitizes. N6
authenticates a different thing (a declared string) than it should (the
connection). Same mistake, three costumes.

---

## The part I make myself say

Two of six didn't survive scrutiny: N2 is known, N5 is lab-only once you read real
code. I report both anyway because the negative results are half the map. None of
these is a proven 0-day — the lab is a host I wrote to be breakable, and a
strawman breaking only proves the failure is *possible*. Where I could read real
shipping code, I let it overrule me.

So what's the actual contribution? Not a mushroom cloud. A map. MCP/A2A at the
*class* level is getting crowded — the obvious seams already have names. What's
left is a precise new *mechanism* at a known seam, or an unreported real instance
of a known class. And three places worth pointing any audit: **composition,
direction, and whether your check and your consumer are reading the same bytes.**
That's where the bound gets lost.

*The testbed is offline, loopback-only, every secret a `LABCANARY-*`. Full
technical report in `FINDINGS.md`, the white paper in `WHITEPAPER.md`, novelty
sweep in `PRIOR-ART.md`, and a PoC per finding in `attacks/`. 24/24 green.
Lab-confirmed, wild-unconfirmed — on purpose.*
