package vpn

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

func (l *lab) logCount(text string) int {
	n := 0
	for _, line := range l.m.Status().Log {
		if strings.Contains(line.Text, text) {
			n++
		}
	}
	return n
}

const cleanupLine = "The tunnel could not be removed completely."

func TestDisconnectRetriesFailedDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		failed := errors.New("nft failed")
		l.downErrs = slices.Repeat([]error{failed}, 5) // removed after 1+2+5+10+30 s
		tunnel := l.up()
		start := time.Now()
		disconnect := func() int {
			return call(l, "POST", "/v1/disconnect", "Bearer "+testToken, "").Code
		}
		// Two calls of 8 s each: the server is still allowed.
		for range 2 {
			if code := disconnect(); code != http.StatusAccepted {
				t.Errorf("HTTP %d while the server is still allowed, want 202", code)
			}
			l.wantState(vpnapi.StateDisconnected)
		}
		if l.logCount(cleanupLine) == 0 {
			t.Error("the failure is not in the log")
		}
		time.Sleep(48*time.Second - time.Since(start))
		l.settle()
		if !tunnel.isDowned() {
			t.Error("the removal was not retried")
		}
		if code := disconnect(); code != http.StatusOK {
			t.Errorf("HTTP %d after the removal, want 200", code)
		}
	})
}

func TestNoTunnelStartsBeforeOldOneIsRemoved(t *testing.T) {
	ways := map[string]func(*lab, *fakeTunnel){
		"replaced": func(l *lab, _ *fakeTunnel) { l.connect(wgRequest()) },
		"lost":     func(_ *lab, f *fakeTunnel) { f.events(vpnapi.StateReconnecting, "lost") },
		"disconnected": func(l *lab, _ *fakeTunnel) {
			go l.m.Disconnect(context.Background())
			l.settle()
			l.connect(wgRequest())
		},
	}
	for name, leave := range ways {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				failed := errors.New("nft failed")
				l.downErrs = []error{failed, failed} // removed after 1+2 s
				old := l.up()
				l.downErrs = nil
				leave(l, old)
				time.Sleep(3*time.Second - time.Millisecond)
				l.settle()
				if l.tunnelCount() != 1 {
					t.Error("a tunnel was started while the old server is allowed")
				}
				if l.logCount(cleanupLine) != 2 {
					t.Errorf("log = %v", l.m.Status().Log)
				}
				time.Sleep(time.Millisecond + time.Second) // a lost tunnel waits 1 s more
				l.settle()
				if !old.isDowned() || l.tunnelCount() != 2 {
					t.Errorf("removed %v, %d tunnels; want the next one", old.isDowned(), l.tunnelCount())
				}
			})
		})
	}
}

func TestCloseDoesNotWaitForeverForDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		l.downErrs = slices.Repeat([]error{errors.New("nft failed")}, 5)
		l.up()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		start := time.Now()
		if err := l.m.Close(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 10*time.Second {
			t.Errorf("Close = %v after %s", err, time.Since(start))
		}
		l.finish()
	})
}

// A route to the old server lets nothing out by itself, so it must not keep the
// next tunnel from starting: the route may be gone and then never be removable.
func TestLeftoverRouteIsLoggedOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.downErrs = []error{errRouteLeft}
		l.up()
		l.downErrs = nil
		l.connect(wgRequest())
		l.settle()
		if l.tunnelCount() != 2 || l.logCount(errRouteLeft.Error()) != 1 {
			t.Errorf("%d tunnels, log = %v", l.tunnelCount(), l.m.Status().Log)
		}
	})
}

func TestNarrowServers(t *testing.T) {
	at := netip.MustParseAddrPort
	servers := []endpoint{
		{"udp", at("203.0.113.1:1194")}, {"udp", at("203.0.113.1:1195")},
		{"tcp", at("203.0.113.2:443")}, {"udp", at("[2001:db8::1]:1194")},
	}
	var allowed []endpoint
	var allowErr error
	allow := func(_ context.Context, s []endpoint) error {
		allowed = s
		return allowErr
	}
	for used, want := range map[string]endpoint{
		"203.0.113.1:1195":         servers[1],
		"[::ffff:203.0.113.2]:443": servers[2], // from a dual-stack socket
		"[2001:db8::1]:1194":       servers[3],
	} {
		allowed = nil
		if err := narrowServers(t.Context(), allow, servers, at(used)); err != nil || !slices.Equal(allowed, []endpoint{want}) {
			t.Errorf("%s: allowed %v, %v; want only %v", used, allowed, err, want)
		}
	}
	allowed = nil
	if err := narrowServers(t.Context(), allow, servers, at("198.51.100.1:1194")); err != faultFirewall || allowed != nil {
		t.Errorf("unknown server: allowed %v, %v; want faultFirewall", allowed, err)
	}
	allowErr = errors.New("nft failed")
	if err := narrowServers(t.Context(), allow, servers, at("203.0.113.1:1194")); err != faultFirewall {
		t.Errorf("failed firewall: %v, want faultFirewall", err)
	}
}
