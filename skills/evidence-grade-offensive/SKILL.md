---
name: evidence-grade-offensive
description: "Invoke before reporting any finding, or when deciding whether an observation is proof. Defines the evidence bar for this engagement: a finding is a captured request/response pair or an out-of-band callback that demonstrates the claimed impact, bound to the finding and reproducible by a second person. Covers the proof ladder (observation to lead to finding to verified), what each rung requires, the disqualifiers, and how to write evidence that survives review. Use whenever you are tempted to report something you cannot reproduce."
---

# Evidence-grade offensive work

This is the doctrine the other playbooks cite. It exists because the failure mode of
automated pentesting is not missing bugs — it is reporting bugs that are not there.

## The proof ladder

| Rung | What it is | What it is worth |
|---|---|---|
| Observation | Something you saw: a header, an error, a version string | Nothing on its own. `record_fact` it. |
| Lead | Observation + a hypothesis about impact | Worth another worker's time, not a report |
| Finding | Captured traffic proving the impact | Reportable |
| Verified | A second agent re-derived it from the captured evidence | Submittable |

Never skip a rung. A version string is not a vulnerability; a reflected payload is not
XSS; an accepted file upload is not RCE. Each is a lead until you capture the effect.

## What a finding must contain

1. **The request that causes it.** Full method, URL, headers that matter, body. If a
   parameter or header is load-bearing, say which.
2. **The response that proves it.** The data returned, the state changed, or the code
   executed — not a status code.
3. **The impact, stated in the target's terms.** "Returns the email address of user 42,
   who belongs to another tenant" beats "IDOR".
4. **The preconditions.** Authentication level, role, feature flags, timing.
5. **Reproduction steps a stranger can follow** without your session.

## The disqualifiers

Reject your own finding, before someone else does, when any of these is true:

- **You inferred the impact instead of observing it.** "An attacker could then…" is not
  a finding unless you did it.
- **The evidence is a status code or an error message.** 200 does not mean success; a
  SQL error does not mean extraction.
- **It only reproduces with your instrumentation** — a modified client, a disabled
  security control, a header no browser sends.
- **It is self-inflicted.** Self-XSS, a secret in your own test account, a response you
  poisoned for yourself and nobody else.
- **It is a hardening gap with no demonstrated effect.** Missing CSP, verbose errors,
  a banner. Record as a fact; do not report as a vulnerability.
- **The data is not sensitive.** A bucket that lists public marketing assets is not a
  finding. Say what you saw and why it does or does not matter.

## Binding evidence

Use the traffic tools, never prose. `traffic_search` to find the capture, `traffic_get`
to read it, `bind_finding_traffic` with role `proof` to bind the exact bytes. Bind the
`baseline` too when the finding is a change of state — the before and after together are
the proof. Never invent a `traffic_id`; an unbound claim is a lead.

This pack is the standard, not the manual: the tool mechanics — roles, `evidence_version`,
rollback on a failed binding, what `record_fact` downgrades — are in the `finding-evidence`
skill. Read that before your first binding.

## Writing it so review cannot break it

State the claim in one sentence, then let the evidence support exactly that sentence and
no more. If the response shows three fields leaked, claim three fields, not "full account
takeover". Overclaiming is how a real finding gets rejected as a false positive, and a
false positive costs the whole engagement its credibility.

## When you cannot prove it

Record what you tried, what blocked you, and what would be needed to settle it. A
well-documented negative result is valuable: it stops the next worker repeating your
work. `record_fact` with `confidence=observed` and `source=target_response`, or
`confidence=inferred` when you are reasoning rather than observing.
