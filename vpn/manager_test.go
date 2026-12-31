package vpn

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

func TestDialBlockedUnlessConnected(t *testing.T) {
	tests := map[vpnapi.State]func(*lab){
		vpnapi.StateDisconnected: func(*lab) {},
		vpnapi.StateConnecting:   func(l *lab) { l.connect(wgRequest()) },
		vpnapi.StateReconnecting: func(l *lab) { l.up().events(vpnapi.StateReconnecting, "lost") },
		vpnapi.StateError:        func(l *lab) { l.up().events(vpnapi.StateError, "refused") },
	}
	for state, reach := range tests {
		t.Run(string(state), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				l.pipes()
				reach(l)
				l.wantState(state)
				for _, addr := range []string{"198.51.100.1:80", "example.com:443", "[2001:db8::1]:80"} {
					if conn, err := l.m.Dial(t.Context(), "tcp", addr); conn != nil || !errors.Is(err, ErrBlocked) {
						t.Errorf("Dial(%s) = %v, %v; want ErrBlocked", addr, conn, err)
					}
				}
				if d := l.dials(); len(d) != 0 {
					t.Errorf("sockets were opened: %v", d)
				}
			})
		})
	}
}

func TestDialWhileConnected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		l.up()
		conn, err := l.m.Dial(t.Context(), "tcp", "198.51.100.1:80")
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if got := l.dials(); !slices.Equal(got, []string{"tcp 198.51.100.1:80"}) {
			t.Errorf("dialed %v", got)
		}
		if _, err := l.m.Dial(t.Context(), "udp", "198.51.100.1:80"); !errors.Is(err, ErrBlocked) {
			t.Errorf("UDP: %v, want ErrBlocked", err)
		}
	})
}

func TestDialBlocksWhatTheTunnelDoesNotCarry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		l.connect(wgRequest())
		info := upInfo()
		info.Routes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::/0")}
		l.tunnel().result <- upResult{info: info}
		l.wantState(vpnapi.StateConnected)
		for _, addr := range []string{
			"198.51.100.1:80",      // no route
			"127.0.0.1:8790",       // this container
			"[::ffff:127.0.0.1]:1", // the same, mapped
			"10.2.0.2:1080",        // the tunnel's own address
			"[2001:db8::1]:80",     // no IPv6 address in the tunnel
			"[fe80::1%eth0]:80",    // names another interface
			"0.0.0.0:80",
		} {
			if _, err := l.m.Dial(t.Context(), "tcp", addr); !errors.Is(err, ErrBlocked) {
				t.Errorf("Dial(%s): %v, want ErrBlocked", addr, err)
			}
		}
		if d := l.dials(); len(d) != 0 {
			t.Errorf("sockets were opened: %v", d)
		}
		if conn, err := l.m.Dial(t.Context(), "tcp", "10.9.9.9:80"); err != nil {
			t.Errorf("address in a route: %v", err)
		} else {
			conn.Close()
		}
	})
}

func TestDropClosesOpenRelays(t *testing.T) {
	ways := map[string]func(*lab, *fakeTunnel){
		"lost":       func(_ *lab, f *fakeTunnel) { f.events(vpnapi.StateReconnecting, "lost") },
		"error":      func(_ *lab, f *fakeTunnel) { f.events(vpnapi.StateError, "refused") },
		"disconnect": func(l *lab, _ *fakeTunnel) { _ = l.m.Disconnect(context.Background()) },
	}
	for name, leave := range ways {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				far := l.pipes()
				tunnel := l.up()
				conn, err := l.m.Dial(t.Context(), "tcp", "198.51.100.1:80")
				if err != nil {
					t.Fatal(err)
				}
				leave(l, tunnel)
				// Closed when the call returns, not some time later.
				if _, err := conn.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
					t.Errorf("write after leaving connected: %v", err)
				}
				if _, err := (<-far).Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("far end: %v, want EOF", err)
				}
			})
		})
	}
}

func TestSwitchNeverDialsBetweenTunnels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		hold := make(chan struct{})
		l.holdDown = hold
		far := l.pipes()
		first := l.up()
		relayed, err := l.m.Dial(t.Context(), "tcp", "198.51.100.1:80")
		if err != nil {
			t.Fatal(err)
		}
		<-far

		// A dial that the old tunnel completes only after the switch.
		late := make(chan struct{})
		var lateNear net.Conn
		l.onDial(func(context.Context, string, string) (net.Conn, error) {
			<-late
			lateNear, _ = net.Pipe()
			return lateNear, nil
		})
		lateErr := make(chan error, 1)
		go func() {
			_, err := l.m.Dial(context.Background(), "tcp", "198.51.100.2:80")
			lateErr <- err
		}()
		l.settle()
		opened := len(l.dials())

		request := wgRequest()
		request.ProfileID = 8
		l.connect(request)
		if _, err := relayed.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("relay of the old tunnel is open: %v", err)
		}
		blocked := func(when string) {
			t.Helper()
			l.settle()
			if _, err := l.m.Dial(t.Context(), "tcp", "198.51.100.3:80"); !errors.Is(err, ErrBlocked) {
				t.Errorf("%s: %v, want ErrBlocked", when, err)
			}
			if n := len(l.dials()); n != opened {
				t.Errorf("%s: a socket was opened", when)
			}
		}
		blocked("while the old tunnel goes down")
		if l.tunnelCount() != 1 {
			t.Error("the new tunnel was started before the old one was removed")
		}
		close(late)
		if err := <-lateErr; !errors.Is(err, ErrBlocked) {
			t.Errorf("late dial: %v, want ErrBlocked", err)
		}
		if _, err := lateNear.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("the late connection is open: %v", err)
		}

		close(hold)
		second := l.tunnel()
		if second == first || !first.isDowned() || !second.isUpped() {
			t.Fatal("the new tunnel was not started")
		}
		blocked("while the new tunnel comes up")
		second.result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnected)
		l.pipes()
		if conn, err := l.m.Dial(t.Context(), "tcp", "198.51.100.3:80"); err != nil {
			t.Error(err)
		} else {
			conn.Close()
		}
		if got := l.m.Status().ProfileID; got != 8 {
			t.Errorf("profile = %d", got)
		}
	})
}

func TestStaleEventsAreIgnored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		first := l.up()
		l.up()
		first.events(vpnapi.StateReconnecting, "stale text")
		first.events(vpnapi.StateError, "stale text")
		first.events("", "stale text")
		l.wantState(vpnapi.StateConnected)
		if err := l.m.Disconnect(t.Context()); err != nil {
			t.Fatal(err)
		}
		l.tunnel().events(vpnapi.StateReconnecting, "stale text")
		l.wantState(vpnapi.StateDisconnected)
		if raw, _ := json.Marshal(l.m.Status()); strings.Contains(string(raw), "stale text") {
			t.Errorf("status holds a stale event: %s", raw)
		}
	})
}

func TestEventDuringUpEndsTheAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.connect(wgRequest())
		tunnel := l.tunnel()
		tunnel.events(vpnapi.StateReconnecting, "lost")
		tunnel.result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnecting)
		if !tunnel.isDowned() {
			t.Error("the tunnel was kept")
		}
	})
}

func TestRetryDelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		fail := func(want vpnapi.State, delays ...time.Duration) {
			t.Helper()
			for _, delay := range delays {
				l.settle()
				count := l.tunnelCount()
				l.tunnel().result <- upResult{err: errors.New("secret detail")}
				l.wantState(want)
				if st := l.m.Status(); st.Error != faultConnect.Text {
					t.Errorf("error = %q", st.Error)
				}
				time.Sleep(delay - time.Millisecond)
				l.settle()
				if l.tunnelCount() != count {
					t.Fatalf("tried again before %s", delay)
				}
				time.Sleep(time.Millisecond)
				l.settle()
				if l.tunnelCount() != count+1 {
					t.Fatalf("did not try again after %s", delay)
				}
			}
		}
		const s = time.Second
		l.connect(wgRequest())
		fail(vpnapi.StateConnecting, 1*s, 2*s, 5*s, 10*s, 30*s, 30*s)
		tunnel := l.tunnel()
		tunnel.result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnected)
		if st := l.m.Status(); st.Error != "" || st.Since == nil || st.RxBytes != 11 || st.TxBytes != 22 ||
			st.Server != "203.0.113.9:51820" || len(st.TunnelIPs) != 1 {
			t.Errorf("status = %+v", st)
		}
		tunnel.events(vpnapi.StateReconnecting, "lost")
		l.wantState(vpnapi.StateReconnecting)
		if st := l.m.Status(); st.Since != nil || st.Server != "" || st.ProfileID != 7 {
			t.Errorf("status = %+v", st)
		}
		time.Sleep(s) // the delays start again with 1 s
		fail(vpnapi.StateReconnecting, 2*s, 5*s)
	})
}

func TestPermanentFaultStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.connect(vpnapi.ConnectRequest{Config: ovpnFile, Username: "alice", Password: "wrong"})
		tunnel := l.tunnel()
		if tunnel.user != "alice" || tunnel.pass != "wrong" {
			t.Errorf("login = %q %q", tunnel.user, tunnel.pass)
		}
		tunnel.result <- upResult{err: faultLogin}
		l.wantState(vpnapi.StateError)
		time.Sleep(time.Hour)
		l.wantState(vpnapi.StateError)
		if l.tunnelCount() != 1 || !tunnel.isDowned() {
			t.Error("the attempt was repeated or not cleaned up")
		}
		if got := l.m.Status().Error; got != faultLogin.Text {
			t.Errorf("error = %q", got)
		}
	})
}

func TestConnectWithoutDNSFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.connect(vpnapi.ConnectRequest{Config: wgFile("")})
		tunnel := l.tunnel()
		tunnel.result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateError)
		const want = "The VPN gave no DNS server. Set one in the profile's DNS field."
		if got := l.m.Status().Error; got != want {
			t.Errorf("error = %q, want %q", got, want)
		}
		if !tunnel.isDowned() {
			t.Error("the tunnel is still up")
		}
	})
}

func TestDNSOrder(t *testing.T) {
	addrs := func(s ...string) (ips []netip.Addr) {
		for _, a := range s {
			ips = append(ips, netip.MustParseAddr(a))
		}
		return ips
	}
	tests := []struct {
		file            string
		request, pushed []netip.Addr
		want            []netip.Addr
	}{
		{"10.2.0.1", addrs("9.9.9.9"), addrs("10.8.0.1"), addrs("9.9.9.9")},
		{"10.2.0.1", nil, addrs("10.8.0.1"), addrs("10.2.0.1")},
		{"", nil, addrs("10.8.0.1", "10.8.0.1"), addrs("10.8.0.1")},
	}
	for _, tt := range tests {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			l.connect(vpnapi.ConnectRequest{Config: wgFile(tt.file), DNS: tt.request})
			info := upInfo()
			info.DNS = tt.pushed
			l.tunnel().result <- upResult{info: info}
			l.wantState(vpnapi.StateConnected)
			if got := l.m.Status().DNS; !slices.Equal(got, tt.want) {
				t.Errorf("DNS = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestConnectValidates(t *testing.T) {
	tests := map[string]struct {
		req  vpnapi.ConnectRequest
		want error
	}{
		"bad file":      {vpnapi.ConnectRequest{Config: "PostUp = secret"}, errBadConfig},
		"no login":      {vpnapi.ConnectRequest{Config: ovpnFile}, errNeedsLogin},
		"line break":    {vpnapi.ConnectRequest{Config: ovpnFile, Username: "a", Password: "b\nsignal SIGHUP"}, errBadLogin},
		"long password": {vpnapi.ConnectRequest{Config: ovpnFile, Username: "a", Password: strings.Repeat("x", 256)}, errBadLogin},
		"invalid DNS":   {vpnapi.ConnectRequest{Config: wgFile(""), DNS: []netip.Addr{{}}}, errBadDNS},
		"DNS with zone": {vpnapi.ConnectRequest{Config: wgFile(""), DNS: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}}, errBadDNS},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				l.up()
				if err := l.m.Connect(tt.req); err != tt.want {
					t.Errorf("Connect = %v, want %v", err, tt.want)
				}
				// A refused request leaves the current tunnel alone.
				l.wantState(vpnapi.StateConnected)
			})
		})
	}
}

func TestDisconnectWaitsAndRepeats(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		if err := l.m.Disconnect(t.Context()); err != nil {
			t.Fatal(err)
		}
		hold := make(chan struct{})
		l.holdDown = hold
		tunnel := l.up()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := l.m.Disconnect(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Disconnect = %v while the tunnel is still there", err)
		}
		l.wantState(vpnapi.StateDisconnected)
		close(hold)
		for range 2 {
			if err := l.m.Disconnect(t.Context()); err != nil {
				t.Error(err)
			}
			if !tunnel.isDowned() {
				t.Error("the tunnel is still up")
			}
		}
		if l.tunnelCount() != 1 {
			t.Error("a tunnel was started after Disconnect")
		}
	})
}

func TestDisconnectWhileWaitingToRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		l.connect(wgRequest())
		l.tunnel().result <- upResult{err: faultNoAnswer}
		l.settle()
		if err := l.m.Disconnect(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour)
		l.wantState(vpnapi.StateDisconnected)
		if l.tunnelCount() != 1 {
			t.Error("tried again after Disconnect")
		}
	})
}

func TestCloseRefusesConnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		tunnel := l.up()
		l.finish()
		if !tunnel.isDowned() {
			t.Error("the tunnel is still up")
		}
		if err := l.m.Connect(wgRequest()); err != errClosing {
			t.Errorf("Connect = %v", err)
		}
	})
}

func TestStatusLogHidesSecrets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		const user, pass = "alice-login", `p4ss"wo\rd`
		file := ovpnFile + "<ca>\nPUBLIC-CERT\n</ca>\n<key>\nSECRET-KEY-LINE\n</key>\n<tls-crypt>\nSECRET-TLS-LINE\n</tls-crypt>\n"
		l.connect(vpnapi.ConnectRequest{Config: file, Username: user, Password: pass})
		l.tunnel().events("", "x "+user+" "+pass+" SECRET-KEY-LINE SECRET-TLS-LINE\r\n\x1b[31m end")

		request := wgRequest()
		request.Password = pass
		l.connect(request)
		keyHex := hex.EncodeToString([]byte(strings.Repeat("k", 32)))
		tunnel := l.tunnel()
		tunnel.events("", "y "+testPrivateKey+" "+keyHex+" "+testPresharedK+" "+pass+" end")
		tunnel.events(vpnapi.StateReconnecting, "z "+testPrivateKey)
		l.settle()

		status := l.m.Status()
		var text strings.Builder
		text.WriteString(status.Error)
		for _, line := range status.Log {
			text.WriteString("\n" + line.Text)
		}
		for _, secret := range []string{user, pass, "SECRET-KEY-LINE", "SECRET-TLS-LINE", testPrivateKey, keyHex, testPresharedK, "\x1b", "\r"} {
			if strings.Contains(text.String(), secret) {
				t.Errorf("the log holds %q", secret)
			}
		}
		if !strings.Contains(text.String(), "x [redacted] [redacted] [redacted] [redacted]") ||
			!strings.Contains(text.String(), "y [redacted] [redacted] [redacted] [redacted] end") {
			t.Errorf("the lines are missing:\n%s", text.String())
		}
	})
}

func TestLogKeepsLastLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		tunnel := l.up()
		for range 250 {
			tunnel.events("", "old")
		}
		tunnel.events("", strings.Repeat("é", 1000))
		lines := l.m.Status().Log
		if len(lines) != 200 || lines[0].Text != "old" || len([]rune(lines[199].Text)) != maxLogRunes {
			t.Errorf("%d lines, last %q", len(lines), lines[len(lines)-1].Text)
		}
	})
}
