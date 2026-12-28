package sandbox

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// MaxReferenceHosts caps the operator reference_hosts setting and the
// reference_hosts field of one exec/MCP request.
const MaxReferenceHosts = 50

// CanonicalReferenceHost validates one exact reference host name and returns its
// canonical lower-case ASCII spelling. Reference hosts are host names only: no
// suffix/wildcard, URL, port, IP address, CIDR, single label or localhost.
func CanonicalReferenceHost(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty host name")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", errors.New("contains whitespace or a control character")
		}
	}
	s := raw
	if strings.HasPrefix(s, ".") {
		return "", errors.New("must not start with a dot or wildcard")
	}
	if strings.HasSuffix(s, "..") {
		return "", errors.New("has an empty label")
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", errors.New("empty host name")
	}
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(s))
	if err != nil || ascii == "" {
		return "", errors.New("not a valid host name")
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", errors.New("is an IP address, not a host name")
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", errors.New("is a single label, not a host name")
	}
	if len(ascii) > 253 {
		return "", errors.New("host name is longer than 253 bytes")
	}
	for _, label := range labels {
		if label == "" {
			return "", errors.New("has an empty label")
		}
		if len(label) > 63 {
			return "", errors.New("has a label longer than 63 bytes")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("has a label starting or ending with '-'")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("contains a character that is not valid in a host name")
			}
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return "", errors.New("looks like an IP address, not a host name")
	}
	if ascii == "localhost" || strings.HasSuffix(ascii, ".localhost") {
		return "", errors.New("localhost is not allowed")
	}
	return ascii, nil
}

// NormalizeReferenceHosts validates, canonicalizes and de-duplicates a
// reference host list, preserving order. It enforces MaxReferenceHosts.
func NormalizeReferenceHosts(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	if len(entries) > MaxReferenceHosts {
		return nil, fmt.Errorf("at most %d reference hosts are allowed (got %d)", MaxReferenceHosts, len(entries))
	}
	seen := make(map[string]bool, len(entries))
	for i, raw := range entries {
		host, err := CanonicalReferenceHost(raw)
		if err != nil {
			return nil, fmt.Errorf("reference_hosts[%d] %q: %w", i, raw, err)
		}
		if seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out, nil
}

// ReferenceHostMatches reports whether host is one of the canonical exact
// reference hosts. It is an exact-name match: a reference host never covers a
// subdomain.
func ReferenceHostMatches(referenceHosts []string, host string) bool {
	h, err := CanonicalReferenceHost(host)
	if err != nil {
		return false
	}
	for _, ref := range referenceHosts {
		r, rerr := CanonicalReferenceHost(ref)
		if rerr == nil && r == h {
			return true
		}
	}
	return false
}

// EgressScopeWithReferenceHosts combines the task's own egress scope with the
// operator reference_hosts list. The reference hosts stay separate from domains
// and are supplied only to the built egress policy as exact-host entries.
//
//   - If the task has no approved egress of its own (domains and CIDRs are both
//     empty), the reference hosts add nothing.
//   - A reference host already covered by the task scope is omitted because the
//     scope already wins.
//   - If adding the reference hosts would exceed MaxScopeEntries or
//     MaxScopeBytes, the whole reference list is left out.
//
// effectiveDomains is the allowlist to pass to NewEgressPolicy; applied is the
// list of reference hosts that actually widened this task's scope; note explains
// why configured reference hosts were left out (empty when none were omitted).
func EgressScopeWithReferenceHosts(domains, cidrs, referenceHosts []string) (effectiveDomains, applied []string, note string, err error) {
	if len(referenceHosts) == 0 {
		return domains, nil, "", nil
	}
	refs, err := NormalizeReferenceHosts(referenceHosts)
	if err != nil {
		return nil, nil, "", err
	}
	hasEgress := false
	for _, d := range domains {
		if strings.TrimSpace(d) != "" {
			hasEgress = true
			break
		}
	}
	if !hasEgress {
		for _, c := range cidrs {
			if strings.TrimSpace(c) != "" {
				hasEgress = true
				break
			}
		}
	}
	if !hasEgress {
		return domains, nil, "reference hosts are not applied: this task has no approved egress of its own", nil
	}
	var add []string
	for _, ref := range refs {
		if referenceCoveredByScope(domains, ref) {
			continue
		}
		add = append(add, ref)
	}
	if len(add) == 0 {
		return domains, nil, "", nil
	}
	candidate := make([]string, 0, len(domains)+len(add))
	candidate = append(candidate, domains...)
	for _, ref := range add {
		candidate = append(candidate, "="+ref)
	}
	if len(candidate) > MaxScopeEntries || joinedLen(candidate) > MaxScopeBytes {
		return domains, nil, "reference hosts were left out: the task scope plus reference_hosts would exceed the egress scope limits", nil
	}
	return candidate, add, "", nil
}

// referenceCoveredByScope reports whether an exact reference host is already
// covered by one of the task's scope domains (suffix entries cover subdomains,
// leading "=" entries cover only that exact host, matching NewEgressPolicy).
func referenceCoveredByScope(domains []string, ref string) bool {
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		exact := strings.HasPrefix(d, "=")
		if exact {
			d = strings.TrimPrefix(d, "=")
		} else {
			d = strings.TrimPrefix(d, "*.")
			d = strings.TrimPrefix(d, ".")
		}
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		spellings := []string{d}
		if ascii := ScopeDomainASCII(d); ascii != d {
			spellings = append(spellings, ascii)
		}
		for _, candidate := range spellings {
			if exact {
				if ref == candidate {
					return true
				}
				continue
			}
			if ref == candidate || strings.HasSuffix(ref, "."+candidate) {
				return true
			}
		}
	}
	return false
}
