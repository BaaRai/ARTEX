package sandbox

import (
	"net/netip"
	"testing"
)

func TestNAT64IPv4DecodesEmbeddedAddress(t *testing.T) {
	v4, ok := NAT64IPv4(netip.MustParseAddr("64:ff9b::5db8:d822"))
	if !ok || v4.String() != "93.184.216.34" {
		t.Fatalf("NAT64IPv4 = %v, %v", v4, ok)
	}
	if _, ok := NAT64IPv4(netip.MustParseAddr("2001:db8::1")); ok {
		t.Fatal("non-NAT64 address decoded")
	}
	if _, ok := NAT64IPv4(netip.MustParseAddr("93.184.216.34")); ok {
		t.Fatal("plain IPv4 address decoded")
	}
}
