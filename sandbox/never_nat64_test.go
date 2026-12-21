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

func TestSetNeverKeepsMappedV4GuardWithoutBlockingNativeIPv4(t *testing.T) {
	pol, err := NewEgressPolicy("t1", nil, []string{"93.184.216.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetNever([]string{"::ffff:0:0/96", "10.96.0.0/12"}); err != nil {
		t.Fatal(err)
	}
	if pol.DeniedByNever(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("native IPv4 was wrongly denied by ::ffff:0:0/96")
	}
	if !pol.ipInScopeCIDR(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("approved native IPv4 was wrongly excluded from scope")
	}
	if !pol.DeniedByNever(netip.MustParseAddr("::ffff:93.184.216.34")) {
		t.Fatal("IPv4-mapped IPv6 address was not denied by ::ffff:0:0/96")
	}
	if !pol.DeniedByNever(netip.MustParseAddr("10.96.0.1")) {
		t.Fatal("cluster CIDR was not denied")
	}
}
