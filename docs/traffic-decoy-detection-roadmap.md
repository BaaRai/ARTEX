# Decoy and honeypot detection: roadmap

The `traffic` package reviews the exchanges a task has already recorded and, when a
host answers like a trap rather than the application, stops trusting those answers:
a finding proved only on a flagged route cannot close a goal (`decoy_evidence.go`),
and the planner drops leads on it. Today three passive checks run:

- **guessed-path** (`decoy_guessed.go`): a `200` on a route outside the
  application's own links that has lost the recurring response-header fingerprint,
  with `Server` missing or changed and no backend identity header, or whose body
  repeats across directories.
- **hidden-path** (`deception.go`): a route named only in a comment or a hidden
  element whose page is likewise missing that fingerprint.
- **llm-honeypot** (`llm_honeypot.go`): a host where at least two of
  {latency tracks body size, text that orders an agent around or vouches for its
  security, state that contradicts itself} hold together.

Modern deception fronts are built specifically to pass these. The most common
evasion is to copy the application's recurring headers onto the decoy so it no
longer loses the fingerprint. This release adds the first counter to that:

- **mirrored-fingerprint** (`mirrored_validators.go`): an `ETag` is a function of
  the body, so a real route returns the same `ETag` for the same bytes. A front
  that regenerates the validator on every answer returns two different `ETags` for
  one byte-identical page. The rule flags only that: identical bodies, different
  strong validators, on one route. It stays silent when the body changed or no
  `ETag` is sent, so a caching application is never marked.

This note lays out the rest, so each can land as its own small, testable PR.

## Principles

Two hold for every rule here, matching the three that already ship:

1. **Corroboration over a single tell.** Every trace a detector keys on also occurs
   on real targets sometimes. A rule fires only on a contradiction a real server
   does not produce, or on two independent families holding together. When in
   doubt it stays unmarked: a false "this is a decoy" wastes a real lead.
2. **Passive first.** The detector reviews traffic the task already captured. A
   rule that needs a crafted request (an *active probe*) is a larger change to the
   agent's behaviour and is called out as such below.

## Passive candidates (review recorded traffic)

| Behaviour a decoy front shows | How to detect it passively |
|---|---|
| **Mirrored identity headers** (copies the app's recurring headers) | Shipped here via the validator contradiction. Extend to `Last-Modified` moving while the body is unchanged, and to a `Set-Cookie` session id that is never reflected on a follow-up. |
| **Planted links around a decoy** (a route is linked from a page only so the guessed/hidden rules skip it) | Flag a rendered route whose body template (its path-stripped body hash) matches a route the guessed-path rule already flagged: the link target is cut from the same cloth. Requires two or more such witnesses to fire. |
| **Shallow emulated state** (a created object cannot be read back, or a list re-shapes with no write between) | The `inconsistent_state` family already covers part of this; broaden it to write-then-read on the same key and to collection membership that drops an item it just showed. |
| **Token-wasting walls** (an endless body or never-terminating pagination meant to burn budget) | Flag a route whose successive pages never shrink and never repeat a cursor while total bytes cross a budget with no new distinct records. |
| **Per-requester content** (the same route answers differently per client fingerprint) | When the task saw one route under two client fingerprints with diverging structure and no auth or cookie to explain it, treat it as generated-per-visitor. |
| **Over-convenient secrets** (a planted credential or key placed to be found) | Correlate a "discovered" secret whose only appearance is one conspicuous file with no supporting references elsewhere in the capture; lower trust rather than mark, to avoid punishing real leaks. |

## Active candidates (need a crafted probe)

These extend the detector beyond passive review, so they belong behind an explicit
capability flag and a maintainer decision on whether they fit ARTEX at all.

| Behaviour | Probe |
|---|---|
| **Catch-all host** (a front that fabricates a site for any name, the L7 analog of a wildcard-DNS probe) | Send a request with a random, never-seen `Host`; flag a host that returns a `200` with the same body for several distinct random names, where a single-vhost application would serve one default or a `404`/`421`. |
| **Probe-UA special-casing** (a front that changes its answer when it sees a scanner or honeypot-probe user agent) | Send one request under a browser UA and one under a honeypot-probe UA to the same route; flag a status or identity-header divergence that only the probe UA draws. |
| **SSH library fingerprint** (a honeypot SSH built on a library announces an algorithm set and HASSH that do not match the OpenSSH version in its banner) | Record the server `KEXINIT`, compute `HASSHServer`, and flag a mismatch against the known HASSH for the version the banner claims. HTTP-focused today, so this may warrant a separate package. |

## Testing

Each rule ships with table tests in `traffic/*_test.go` using the in-package
`deceptionRecord`/`newDecoyRow` fixtures, asserting both that the contradiction is
caught and that the legitimate shape next to it is left unmarked. Run
`go test ./traffic/`.
