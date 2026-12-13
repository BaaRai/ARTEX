package managementnet

import (
	"net/netip"
	"testing"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return addr
}

func TestPrefixesReturnsIndependentCopy(t *testing.T) {
	want := []string{
		"100.64.0.0/10",
		"fd7a:115c:a1e0::/48",
		"64:ff9b::6440:0/106",
		"2002:6440::/26",
	}
	got := Prefixes()
	if len(got) != len(want) {
		t.Fatalf("Prefixes() len = %d, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("Prefixes()[%d] = %s, want %s", i, got[i], want[i])
		}
	}
	got[0] = netip.MustParsePrefix("198.51.100.0/24")
	if again := Prefixes(); again[0].String() != want[0] {
		t.Errorf("mutating the returned slice leaked into the package: Prefixes()[0] = %s, want %s", again[0], want[0])
	}
}

// Contains covers CGNAT 100.64/10, the Tailscale prefix, and the NAT64
// (64:ff9b::/96-based /106) and 6to4 (/26) embeddings of the CGNAT range.
// Boundaries are pinned on both sides of every prefix. Public, RFC1918
// private and loopback addresses are not management-overlay space here.
func TestContains(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		// CGNAT 100.64.0.0/10 boundaries.
		{"100.64.0.0", true},
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"100.63.255.255", false},
		{"100.128.0.0", false},
		// Tailscale fd7a:115c:a1e0::/48 boundaries.
		{"fd7a:115c:a1e0::", true},
		{"fd7a:115c:a1e0::1", true},
		{"fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff", true},
		{"fd7a:115c:a1e1::1", false},
		{"fd7a:115c:a1df:ffff:ffff:ffff:ffff:ffff", false},
		// NAT64 embedding of the CGNAT range: 64:ff9b::6440:0/106.
		{"64:ff9b::6440:0", true},       // embeds 100.64.0.0
		{"64:ff9b::647f:ffff", true},    // embeds 100.127.255.255
		{"64:ff9b::6464:64c8", true},    // embeds 100.100.100.200
		{"64:ff9b::6480:0", false},      // embeds 100.128.0.0
		{"64:ff9b::6400:0", false},      // embeds 100.0.0.0
		{"64:ff9b::808:808", false},     // embeds 8.8.8.8
		{"64:ff9b:1::6464:64c8", false}, // local-use NAT64 64:ff9b:1::/48 is not listed
		// 6to4 embedding of the CGNAT range: 2002:6440::/26.
		{"2002:6440::1", true},          // embeds 100.64.0.0
		{"2002:647f:ffff::1", true},     // embeds 100.127.255.255
		{"2002:6464:64c8::1", true},     // embeds 100.100.100.200
		{"2002:6480::1", false},         // embeds 100.128.0.0
		{"2002:6400::1", false},         // embeds 100.0.0.0
		{"2002:808:808::1", false},      // embeds 8.8.8.8
		{"2001:4860:4860::8888", false}, // public IPv6, not 6to4
		// IPv4-mapped IPv6 is unmapped before the check.
		{"::ffff:100.64.0.1", true},
		{"::ffff:100.128.0.1", false},
		{"::ffff:8.8.8.8", false},
		// Zones are stripped before the check (netip zones exist only on
		// IPv6 addresses; ParseAddr rejects a zone on an IPv4 address).
		{"fd7a:115c:a1e0::1%tailscale0", true},
		{"64:ff9b::6440:0%eth0", true},
		{"2001:db8::1%eth0", false},
		// Public, private and loopback are outside the overlay prefixes.
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"192.168.1.1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"fd00::1", false},
		{"fe80::1", false},
		{"2001:db8::1", false},
	} {
		if got := Contains(mustAddr(t, tc.addr)); got != tc.want {
			t.Errorf("Contains(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if Contains(netip.Addr{}) {
		t.Error("Contains(invalid zero Addr) = true, want false")
	}
}

// IsMetadata is exactly 100.100.100.200, including its NAT64 and 6to4
// embeddings; neighbours and other CGNAT addresses are not metadata.
func TestIsMetadata(t *testing.T) {
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"100.100.100.200", true},
		{"100.100.100.199", false},
		{"100.100.100.201", false},
		{"100.64.0.1", false}, // CGNAT, but not the metadata endpoint
		// IPv4-mapped form.
		{"::ffff:100.100.100.200", true},
		{"::ffff:100.100.100.201", false},
		// NAT64 well-known prefix embedding (64:ff9b::/96).
		{"64:ff9b::6464:64c8", true},
		{"64:ff9b::6464:64c9", false},
		{"64:ff9b::6464:64c8%eth0", true},
		{"64:ff9b::808:808", false},     // embeds 8.8.8.8
		{"64:ff9b:1::6464:64c8", false}, // 64:ff9b:1::/48 is outside the /96 decode
		// 6to4 embedding (2002:<ipv4>::/16): bytes 2..6 carry the IPv4.
		{"2002:6464:64c8::", true},
		{"2002:6464:64c8:ffff::1", true}, // trailing bits do not matter
		{"2002:6464:64c9::", false},
		{"2002:6464:64c8::%eth0", true},
		{"2002:808:808::", false}, // embeds 8.8.8.8
		// Other embedded/linked metadata-looking addresses.
		{"169.254.169.254", false}, // link-local IMDS: not this endpoint
		{"fd00:ec2::254", false},   // AWS IPv6 IMDS: not this endpoint
		{"8.8.8.8", false},
		{"fd7a:115c:a1e0::1", false},
	} {
		if got := IsMetadata(mustAddr(t, tc.addr)); got != tc.want {
			t.Errorf("IsMetadata(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if IsMetadata(netip.Addr{}) {
		t.Error("IsMetadata(invalid zero Addr) = true, want false")
	}
}
