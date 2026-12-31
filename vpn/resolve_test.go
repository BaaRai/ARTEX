package vpn

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

func namedRequest() vpnapi.ConnectRequest {
	r := wgRequest()
	r.Config = strings.Replace(r.Config, "203.0.113.9:", "vpn.example.com:", 1)
	return r
}

func (l *lab) wantEvents(want string) {
	l.Helper()
	l.settle()
	got, open := l.dns.events()
	if got != want {
		l.Errorf("events = %s\nwant     %s", got, want)
	}
	if open {
		l.Error("DNS may still leave the container")
	}
}

// waitForCancel is a resolver that never answers.
func waitForCancel(ctx context.Context, _ string) ([]netip.Addr, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestLookupWindowOrder(t *testing.T) {
	const once = "open, lookup vpn.example.com., close, up"
	tests := map[string]vpnapi.ConnectRequest{
		"wireguard": namedRequest(),
		"openvpn":   {Config: ovpnFile + "remote vpn.example.com 443 tcp\n", Username: "a", Password: "b"},
	}
	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				req.DNS = []netip.Addr{netip.MustParseAddr("10.2.0.1")}
				l.connect(req)
				tunnel := l.tunnel()
				l.wantEvents(once)
				// The tunnel gets addresses only.
				if tunnel.cfg.WG != nil {
					if got := tunnel.cfg.WG.Peers[0].Endpoint; got != "203.0.113.9:51820" {
						t.Errorf("endpoint = %s", got)
					}
				} else if strings.Contains(tunnel.cfg.OpenVPN, "example.com") || !strings.Contains(tunnel.cfg.OpenVPN, "remote 203.0.113.9 443 tcp\n") {
					t.Errorf("text = %s", tunnel.cfg.OpenVPN)
				}
				tunnel.result <- upResult{info: upInfo()}
				l.wantState(vpnapi.StateConnected)

				// A lost tunnel is looked up anew, in a window of its own.
				tunnel.events(vpnapi.StateReconnecting, "lost")
				l.settle()
				time.Sleep(time.Second)
				l.wantEvents(once + ", " + once)
			})
		})
	}
}

func TestNoLookupWindowForAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.up()
		l.wantEvents("up")
	})
}

func TestLookupWindowClosesOnEveryExit(t *testing.T) {
	const pending = "open, lookup vpn.example.com., close"
	t.Run("name not found", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.dns.answer = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
			l.connect(namedRequest())
			l.wantState(vpnapi.StateConnecting)
			l.wantEvents(pending)
			if got := l.m.Status().Error; got != faultServerName.Text {
				t.Errorf("error = %q", got)
			}
		})
	})
	t.Run("timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.dns.answer = waitForCancel
			l.connect(namedRequest())
			time.Sleep(10*time.Second - time.Millisecond)
			l.settle()
			if got, open := l.dns.events(); !open {
				t.Errorf("closed too early: %s", got)
			}
			time.Sleep(time.Millisecond)
			l.wantEvents(pending)
		})
	})
	t.Run("open failed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.dns.openErr = errors.New("nft failed")
			l.connect(namedRequest())
			l.wantState(vpnapi.StateConnecting)
			l.wantEvents("open, close")
			if got := l.m.Status().Error; got != faultFirewall.Text {
				t.Errorf("error = %q", got)
			}
		})
	})
	t.Run("disconnect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.dns.answer = waitForCancel
			l.connect(namedRequest())
			l.settle()
			if err := l.m.Disconnect(t.Context()); err != nil {
				t.Fatal(err)
			}
			l.wantEvents(pending)
			l.wantState(vpnapi.StateDisconnected)
		})
	})
	t.Run("shutdown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			l.dns.answer = waitForCancel
			l.connect(namedRequest())
			l.settle()
			l.finish()
			l.wantEvents(pending)
		})
	})
	t.Run("replaced", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.dns.answer = waitForCancel
			l.connect(namedRequest())
			l.settle()
			l.connect(wgRequest())
			l.wantEvents(pending + ", up")
		})
	})
}

func TestLookupWindowThatStaysOpenStopsEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.dns.closeFails = 3
		l.connect(namedRequest())
		l.wantState(vpnapi.StateError)
		if got := l.m.Status().Error; got != faultDNSRule.Text {
			t.Errorf("error = %q", got)
		}
		// A new Connect, even without a name, has to wait for the removal.
		l.connect(wgRequest())
		time.Sleep(3 * time.Second) // attempts to remove the rule after 1 and 2 s more
		l.settle()
		if l.tunnelCount() != 0 {
			t.Error("a tunnel was started while DNS may leave")
		}
		time.Sleep(5 * time.Second)
		l.wantEvents("open, lookup vpn.example.com., close failed, close failed, close failed, close, up")
	})
}

func TestLookupWindowErrorIsNotRetriedAsAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.dns.closeFails = 1
		l.connect(namedRequest())
		time.Sleep(time.Hour)
		l.wantState(vpnapi.StateError)
		l.wantEvents("open, lookup vpn.example.com., close failed, close")
	})
}

func TestLookupWindowExcludesRelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		// Not while a tunnel is open for traffic.
		l.up()
		l.m.mu.Lock()
		s, a := l.m.session, l.m.attempt
		l.m.mu.Unlock()
		named, err := newSession(namedRequest())
		if err != nil {
			t.Fatal(err)
		}
		defer named.cancel()
		if _, fault := l.m.withServerAddrs(named, a); fault == nil {
			t.Error("names were looked up while connected")
		}
		l.wantEvents("up")

		// And no tunnel is opened for traffic in the window.
		l.m.mu.Lock()
		l.m.blockLocked()
		l.m.state = vpnapi.StateReconnecting
		l.m.mu.Unlock()
		if !l.m.beginLookup(a) {
			t.Fatal("the window was refused")
		}
		if l.m.connected(s, a, upInfo()) {
			t.Error("a tunnel was opened while DNS may leave")
		}
		if _, err := l.m.Dial(t.Context(), "tcp", "198.51.100.1:80"); !errors.Is(err, ErrBlocked) {
			t.Errorf("Dial = %v, want ErrBlocked", err)
		}
		if len(l.dials()) != 0 {
			t.Errorf("sockets were opened: %v", l.dials())
		}
		l.m.endLookup()
	})
}

func TestDialIsBlockedDuringLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		l.dns.answer = waitForCancel
		l.connect(namedRequest())
		l.settle()
		if _, open := l.dns.events(); !open {
			t.Fatal("the window is not open")
		}
		dial, stop := serveLab(l)
		defer stop()
		for _, req := range []string{ipRequest, domainRequest(1, "example.com", 53), domainRequest(1, vpnapi.DNSHost, 53)} {
			if code := request(t, dial(), req); code != 2 {
				t.Errorf("reply %d, want 2", code)
			}
		}
		if len(l.dials()) != 0 {
			t.Errorf("sockets were opened: %v", l.dials())
		}
	})
}
