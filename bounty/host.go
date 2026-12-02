package bounty

import (
	"net/netip"
	"strings"
)

// IsPublicHostname reports whether a normalized DNS hostname is eligible as a
// bounty target. Bounty research must not be aimed at special-use DNS names,
// which commonly resolve locally or have no public DNS meaning.
//
// The input is expected to be lower-case without a trailing dot, as returned
// by the API's host normalizer. IP literals are deliberately rejected: bounty
// targets must be individually reviewable public DNS names.
func IsPublicHostname(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || strings.Contains(host, ".") == false {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	for _, suffix := range []string{
		"localhost", // RFC 6761, including subdomains
		"local",     // multicast DNS
		"test",      // RFC 6761
		"invalid",   // RFC 6761
		"example",   // RFC 6761
		"internal",  // private-use TLD
		"home.arpa", // RFC 8375 home-network namespace
		"onion",     // special-use Tor namespace
		"alt",       // special-use namespace
		"arpa",      // infrastructure namespace, not a bounty web target
	} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	return true
}
