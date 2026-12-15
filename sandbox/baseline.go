package sandbox

import (
	"os"
	"strings"
)

// BaselineDomainsEnv names the environment variable carrying the operator's
// advisory-domain baseline.
//
// This is the answer to a real, repeated failure: a task investigating a
// vulnerable component needs to read public advisories (NVD, GitHub Advisories,
// Wordfence, Patchstack, vendor security pages), but the egress allowlist is
// the task's target scope. An advisory host is not a target, so the operator
// must re-approve it for every task and the agent hits "WebFetch denied:
// domain not in task scope" until they do. The per-task allowlist is the wrong
// place to express a fixed, deployment-wide set of read-only reference hosts.
//
// The baseline is deliberately NOT merged into the task scope: operator-
// approved scope stays a faithful record of "what this task may attack". This
// list is a separate, lower-trust list of domains that may be read. Merging the
// two would make the scope look wider than the operator approved, and would
// break the empty-egress warning (#830), which exists precisely to catch a task
// that has no approved scope.
//
// Deliberately NOT unrestricted. An empty value means no baseline at all, and
// the private/metadata/IPv6 denylist is still consulted first in the dial path,
// so a baseline entry can never open loopback, link-local or cloud metadata.
// The value is a comma-separated list of domain suffixes, matching the task
// scope's own syntax ("sub.example.com" matches the name and its subdomains).
func BaselineDomainsEnv() []string {
	canon, _ := CanonicalBaselineDomains(os.Getenv("ARTEX_BASELINE_DOMAINS"))
	return canon
}

// CanonicalBaselineDomains parses and canonicalizes a comma-separated advisory
// baseline. It returns the accepted suffixes and the rejected entries, so a
// caller can report a typo instead of silently running with a narrower
// baseline than the operator wrote. Entries are canonicalized with the same
// rules as task scope, so a baseline entry can never be admitted by one and
// refused by the other.
//
// The "*" sentinel is rejected here on purpose. The baseline is meant to be a
// curated list of reference hosts; a single "*" entry would turn it into
// autonomous mode's blanket allow-all, which is a different decision with a
// different name and its own switch. Refusing it keeps this variable from
// becoming a quiet backdoor around that switch.
func CanonicalBaselineDomains(raw string) (accepted, rejected []string) {
	for _, field := range ParseCSV(raw) {
		d := strings.ToLower(strings.TrimSpace(field))
		// Normalize the way task scope does: a leading "*." or "." is decoration,
		// the suffix is what matters.
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || d == ScopeSentinel {
			rejected = append(rejected, field)
			continue
		}
		if c, ok := canonScopeDomain(d); ok {
			accepted = append(accepted, c)
			continue
		}
		rejected = append(rejected, field)
	}
	return accepted, rejected
}

// AddBaselineDomains appends the advisory baseline to a domain list, skipping
// entries already present, and returns the widened list. It never adds CIDRs:
// the baseline is about reference HTTPS hosts, and handing out address ranges
// would turn a read-only convenience into a scannable allowlist.
func AddBaselineDomains(domains []string, baseline []string) []string {
	if len(baseline) == 0 {
		return domains
	}
	seen := make(map[string]bool, len(domains)+len(baseline))
	for _, d := range domains {
		seen[strings.ToLower(strings.TrimSpace(d))] = true
	}
	out := domains
	for _, d := range baseline {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}
