package db

import "testing"

// TestSingleHostCIDR locks the fix for the scope-approval banner: a /32 or /128
// must classify as a single host ("ip"), so operator approval of an
// auto-discovered host promotes that row rather than inserting a duplicate.
// Example addresses use the RFC 5737 / RFC 3849 documentation ranges.
func TestSingleHostCIDR(t *testing.T) {
	cases := map[string]bool{
		"192.0.2.1/32":      true,
		"198.51.100.193/32": true,
		"198.51.100.0/24":   false,
		"203.0.113.0/24":    false,
		"2001:db8::1/128":   true,
		"2001:db8::/48":     false,
		"not-an-ip":         false,
		"192.0.2.1":         false, // bare IP has no prefix; handled before this helper
	}
	for v, want := range cases {
		if got := singleHostCIDR(v); got != want {
			t.Errorf("singleHostCIDR(%q) = %v, want %v", v, got, want)
		}
	}
}
