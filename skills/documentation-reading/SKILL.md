---
name: documentation-reading
description: Invoke this skill right after fingerprinting a specific technology, framework, CMS, library, or appliance (name + version) on the target to check for known CVEs/insecure defaults, OR once a specific exploitation technique has already been chosen and needs an exact protocol/API/parameter detail from the vendor's own reference to build a correct payload. A fast, bounded lookup in both cases — never general background reading or learning a technology end to end.
trigger: documentation lookup, changelog check, security advisory, known cve version, fingerprinted version, release notes, vendor advisory, version disclosure, api spec lookup, protocol reference, parameter format, request schema
---

# Documentation Reading (bounded lookup, two modes)

This skill is a **5-to-15-minute lookup**, not a research task. It has two distinct modes
that share the same discipline (narrow question, few fetches, stop at the answer) but
different triggers and different output. Always name which mode you're using before
fetching anything, since it changes how many fetches are justified and what "done" means.

### Mode 1: version-vulnerability check (pre-exploitation)

Right after fingerprinting a component's name+version, check whether that exact version
has a known weakness before spending worker turns fuzzing blind. This is the mode
described in most of this file below.

### Mode 2: exploitation-support lookup (mid-exploitation)

Once a specific technique is already chosen (e.g., "forge a SAML response," "craft a
GraphQL batched mutation," "build a ysoserial-style payload for this exact gadget") and
progress is blocked because the attacker needs an exact protocol/API detail — a field's
required format, a SOAP/WSDL action name, an undocumented-but-published API parameter, a
spec's signature-canonicalization rule — fetch **only** the specific reference page/section
that defines that detail. Do not fetch the product's conceptual/getting-started docs; go
straight to the API reference, RFC section, or spec page that defines the exact construct
needed. Stop the moment the one missing detail is found — this mode exists because the
exploit is already designed and stuck on one concrete unknown, not because research is
starting from scratch. If more than 2-3 fetches are needed to find that one detail, the
technique is under-specified: pause and reconsider the approach with the vulnerability-class
skill that's driving it (e.g., `saml-attacks`, `deserialization`) rather than continuing to
search documentation as a substitute for a plan.

## Mode 1 hard limits (do not exceed these)

- **One component per invocation.** Don't batch "read the docs for everything we found" —
  invoke this once per fingerprinted name+version that's actually relevant to the current
  intent, not for every library in a dependency manifest.
- **Maximum 3 fetches.** In order of priority: (1) the changelog/release-notes page for
  the detected version, (2) the vendor's security-advisories page, (3) a CVE database
  entry (NVD/GitHub Advisories) filtered to that exact version range. Stop after the
  first one that gives a clear answer — don't fetch all three "to be thorough."
- **No crawling.** Fetch the specific page, not the site's full docs tree, and don't
  follow internal links beyond the one page you fetched.
- **No general tutorials, guides, or "getting started" pages.** Those teach how to *use*
  the product, not whether this version is vulnerable — irrelevant to the task.
- **Skip entirely if the version is unknown.** Don't invoke this skill to "read about"
  a technology whose version couldn't be fingerprinted; without a version, there is
  nothing to check against a changelog, and the lookup is pure overhead. Fingerprint
  first (via the recon/recon-adjacent skill already in use), then come back.
- If nothing relevant turns up within the 3-fetch budget, record a one-line fact
  ("no known-vulnerable disclosure found for <component> <version> at release-notes/
  advisories/CVE-db") and move on — do not escalate to a broader web search.

## Mode 1: what counts as a hit worth acting on

- A CVE or advisory whose affected version range includes the exact fingerprinted
  version (not just "the same major version" — check the range).
- A changelog entry for a *later* version that says it "fixes," "hardens," or "removes"
  something the fingerprinted (older) version still has — this is a strong signal even
  without a CVE number.
- A documented insecure default that the vendor's own docs flag (e.g., "debug mode is
  enabled by default before version X," "authentication was optional before version Y").

A hit is a **lead to verify on the live target**, not a finding by itself — confirm the
flagged behavior is actually present/reachable before recording a finding, per the
standing evidence-gate rules in `finding-evidence`.

## Mode 1: workflow

1. Confirm you have a concrete name + version (e.g., "Apache 2.4.49", "jQuery 1.12.4",
   "WordPress 6.1.1", "OpenSSH 7.4") from prior fingerprinting — not a guess.
2. Fetch the changelog/release page covering versions after the fingerprinted one.
   Scan only for entries mentioning security, CVE numbers, auth, or the specific
   subsystem relevant to the current intent (don't read unrelated feature entries).
3. If nothing relevant found, fetch the vendor's dedicated security-advisories page
   (not the general docs) filtered/sorted to the fingerprinted version if the page
   supports it.
4. If still nothing, one CVE-database query for `<product> <version>`, read only the
   summary and affected-version range of the top matches — not each CVE's full writeup.
5. Record the outcome (hit or no-hit) as a fact so other workers don't repeat the same
   lookup for the same component later in the task.

## Mode 2: workflow

1. State the exact unknown blocking progress in one sentence (e.g., "need the required
   XML namespace for a SAML `AttributeStatement` wrapper" or "need the exact field name
   GraphQL expects for a batched-mutation alias"). If this can't be stated in one
   sentence, the technique isn't specified enough yet for a documentation lookup to help.
2. Fetch the single most specific reference source for that unknown: the product's API
   reference (not its guide/tutorial section), the relevant RFC/spec section, or an
   official schema/WSDL/OpenAPI definition.
3. Extract only the field/parameter/section that answers the stated unknown. Record it
   as a fact (e.g., "field X must be formatted as Y per <source>") so it's reusable and
   auditable, then return immediately to executing the technique.
4. If the first fetch doesn't resolve it, one follow-up fetch is acceptable (e.g., the
   spec references another section). A third fetch means stop and reconsider the plan
   with the driving vulnerability-class skill rather than keep searching.

## Boundaries (both modes)

- This skill informs the next action; it never substitutes for actually confirming the
  issue exists on the live target (Mode 1) or for actually testing the crafted payload
  (Mode 2).
- Do not download/install the vendor's full documentation or SDK to read offline —
  fetch only the specific page(s)/section(s) needed for the stated question.
- Mode 2 lookups are expected and necessary when an exploit genuinely needs an exact
  spec detail — don't skip the lookup and guess at a protocol/format detail when the
  authoritative answer is one targeted fetch away; guessing wrong wastes more turns
  than the lookup would have.
