package managementnet

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLocalInterfaceAddresses(t *testing.T) {
	now := time.Unix(1000, 0)
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("203.0.113.9")}, // no prefix: not an interface address of net.InterfaceAddrs
	}
	var err error
	reads := 0
	l := &localAddrs{now: func() time.Time { return now }, list: func() ([]net.Addr, error) {
		reads++
		return addrs, err
	}}
	check := func(want bool, raws ...string) {
		t.Helper()
		for _, raw := range raws {
			if got := l.contains(netip.MustParseAddr(raw)); got != want {
				t.Errorf("contains(%s) = %v, want %v", raw, got, want)
			}
		}
	}
	// The other addresses of the same network are other machines.
	check(false, "203.0.113.6", "203.0.113.8", "203.0.113.0", "2001:db8::8", "192.0.2.7", "64:ff9b::cb00:7106")
	check(true, "203.0.113.7", "::ffff:203.0.113.7", "64:ff9b::cb00:7107", "2002:cb00:7107::1", "2001:db8::7", "2001:db8::7%eth0")
	if l.contains(netip.Addr{}) {
		t.Error("an invalid address is local")
	}
	if reads != 1 {
		t.Fatalf("%d readings, want 1 within the cache time", reads)
	}

	// An address that moved is seen after the cache time, not before.
	addrs = []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.4"), Mask: net.CIDRMask(32, 32)}}
	now = now.Add(localTTL - time.Nanosecond)
	check(true, "203.0.113.7")
	now = now.Add(time.Nanosecond)
	check(false, "203.0.113.7")
	check(true, "198.51.100.4")

	// A failed reading keeps the last known set and is tried again at once.
	now, err, addrs = now.Add(localTTL), errors.New("netlink"), nil
	reads = 0
	check(true, "198.51.100.4", "198.51.100.4")
	if reads != 2 {
		t.Errorf("%d readings after a failure, want one per call", reads)
	}
	err = nil
	check(false, "198.51.100.4")
}

func TestIsLocalInterfaceReadsThisHost(t *testing.T) {
	if !IsLocalInterface(netip.MustParseAddr("127.0.0.1")) {
		t.Error("the loopback address is not seen")
	}
	if IsLocalInterface(netip.MustParseAddr("192.0.2.1")) {
		t.Error("a documentation address is seen as local")
	}
}
