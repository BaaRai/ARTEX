package sandbox

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// TestADBEndpointSkipsUpstream pins the explicit decision that ADB traffic
// never rides the corporate upstream: ARTEX_ADB_ENDPOINTS is an operator
// configuration for LOCAL devices, a policy proxy can neither route nor
// meaningfully audit private device addresses, and tunneling the SOCKS5 ADB
// leg upstream would break the one flow the operator carved out. Every
// other allowed flow still goes through the upstream.
func TestADBEndpointSkipsUpstream(t *testing.T) {
	upLn, upAddr := mustListener(t)
	var upstreamDialed atomic.Bool
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		upstreamDialed.Store(true)
		_ = c.Close()
	}()
	lg, _ := newTempLogger(t)
	p, err := NewEgressPolicy("adb-up", nil, nil, lg)
	if err != nil {
		t.Fatal(err)
	}
	p.Upstream = upstreamFrom(t, "http://"+upAddr)
	p.Never = []netip.Prefix{netip.MustParsePrefix("172.22.0.0/16")}
	p.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.22.0.3:5037")}
	p.ADBSerial = "emulator-5554"
	// No listener exists at 172.22.0.3:5037; the direct dial must fail there
	// (or time out), never at the upstream.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err = p.DialPinned(ctx, "172.22.0.3", 5037, "socks5")
	if err == nil {
		t.Fatal("want a failed direct dial to the absent device")
	}
	if upstreamDialed.Load() {
		t.Fatal("ADB flow was handed to the corporate upstream")
	}
}
