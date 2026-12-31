package vpn

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

var (
	testPrivateKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	testPresharedK = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	testPublicKey  = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("p", 32)))
)

func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

const testToken = "0123456789abcdef0123456789abcdef-token"

func wgFile(dns string) string {
	file := "[Interface]\nPrivateKey = " + testPrivateKey + "\nAddress = 10.2.0.2/32\n"
	if dns != "" {
		file += "DNS = " + dns + "\n"
	}
	return file + "[Peer]\nPublicKey = " + testPublicKey + "\nPresharedKey = " + testPresharedK +
		"\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
}

const ovpnFile = "client\ndev tun\nremote vpn.example.com 1194 udp\nauth-user-pass\n"

func wgRequest() vpnapi.ConnectRequest {
	return vpnapi.ConnectRequest{ProfileID: 7, Config: wgFile("10.2.0.1")}
}

type upResult struct {
	info Info
	err  error
}

// fakeTunnel stays in Up until the test sends a result, or the context ends.
type fakeTunnel struct {
	kind   vpnconf.Kind
	result chan upResult
	// holdDown, if set, keeps Down from returning until it is closed.
	holdDown chan struct{}
	// downErrs are what the first calls of Down return.
	downErrs []error
	misused  func(string)

	mu     sync.Mutex
	upped  bool
	cfg    *vpnconf.Config
	onUp   func()
	downed bool
	events func(vpnapi.State, string)
	user   string
	pass   string
}

func (t *fakeTunnel) Up(ctx context.Context, cfg *vpnconf.Config, user, pass string, events func(vpnapi.State, string)) (Info, error) {
	t.mu.Lock()
	t.upped, t.cfg, t.events, t.user, t.pass = true, cfg, events, user, pass
	t.mu.Unlock()
	t.onUp()
	select {
	case r := <-t.result:
		return r.info, r.err
	case <-ctx.Done():
		return Info{}, ctx.Err()
	}
}

func (t *fakeTunnel) Down() error {
	if t.holdDown != nil {
		<-t.holdDown
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.downed {
		t.misused("Down was called again after it had succeeded")
	}
	if len(t.downErrs) > 0 {
		err := t.downErrs[0]
		t.downErrs = t.downErrs[1:]
		return err
	}
	t.downed = true
	return nil
}

func (t *fakeTunnel) Counters() (rx, tx uint64) { return 11, 22 }

func (t *fakeTunnel) isUpped() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.upped
}

func (t *fakeTunnel) isDowned() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.downed
}

func upInfo() Info {
	return Info{
		Device: tunnelDevice,
		IPs:    []netip.Addr{netip.MustParseAddr("10.2.0.2")},
		Server: "203.0.113.9:51820",
		Routes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
	}
}

// lab is a Manager on fake tunnels and a fake network. Use it in a synctest
// bubble: settle waits until every goroutine is blocked.
type lab struct {
	*testing.T
	m   *Manager
	dns *fakeWindow

	mu       sync.Mutex
	tunnels  []*fakeTunnel
	holdDown chan struct{} // for tunnels made from now on
	downErrs []error       // the same
	dialed   []string
	handler  func(ctx context.Context, network, addr string) (net.Conn, error)
}

func newLab(t *testing.T) *lab {
	l := &lab{T: t}
	l.m = NewManager(func(kind vpnconf.Kind) Tunnel {
		l.mu.Lock()
		defer l.mu.Unlock()
		tunnel := &fakeTunnel{kind: kind, result: make(chan upResult, 1), holdDown: l.holdDown, downErrs: l.downErrs, misused: func(s string) { t.Error(s) }, onUp: func() { l.dns.note("up") }}
		l.tunnels = append(l.tunnels, tunnel)
		return tunnel
	})
	l.dns = &fakeWindow{t: t, answer: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil
	}}
	l.m.window, l.m.lookup = l.dns, l.dns.lookup
	l.m.dialer = func(device string) Dialer {
		if device != tunnelDevice {
			t.Errorf("dialer for device %q", device)
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			l.mu.Lock()
			l.dialed = append(l.dialed, network+" "+addr)
			handler := l.handler
			l.mu.Unlock()
			if handler == nil {
				return nil, errors.New("no handler")
			}
			return handler(ctx, network, addr)
		}
	}
	return l
}

func (l *lab) settle() { synctest.Wait() }

func (l *lab) onDial(h func(ctx context.Context, network, addr string) (net.Conn, error)) {
	l.mu.Lock()
	l.handler = h
	l.mu.Unlock()
}

func (l *lab) dials() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.dialed...)
}

func (l *lab) tunnelCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.tunnels)
}

// tunnel returns the newest tunnel.
func (l *lab) tunnel() *fakeTunnel {
	l.Helper()
	l.settle()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.tunnels) == 0 {
		l.Fatal("no tunnel was made")
	}
	return l.tunnels[len(l.tunnels)-1]
}

func (l *lab) connect(req vpnapi.ConnectRequest) {
	l.Helper()
	if err := l.m.Connect(req); err != nil {
		l.Fatal(err)
	}
}

func (l *lab) wantState(want vpnapi.State) {
	l.Helper()
	l.settle()
	if got := l.m.Status(); got.State != want {
		l.Fatalf("state = %q (%s), want %q", got.State, got.Error, want)
	}
}

// up connects and lets the tunnel come up.
func (l *lab) up() *fakeTunnel {
	l.Helper()
	l.connect(wgRequest())
	tunnel := l.tunnel()
	tunnel.result <- upResult{info: upInfo()}
	l.wantState(vpnapi.StateConnected)
	return tunnel
}

// finish ends all goroutines of the lab, which a bubble requires.
func (l *lab) finish() {
	if err := l.m.Close(context.Background()); err != nil {
		l.Error(err)
	}
}

// pipes makes every dial succeed and returns the far ends.
func (l *lab) pipes() chan net.Conn {
	far := make(chan net.Conn, 100)
	l.onDial(func(context.Context, string, string) (net.Conn, error) {
		near, end := net.Pipe()
		far <- end
		return near, nil
	})
	return far
}

// fakeWindow is a firewall and the resolver behind it. It records the order of
// events and fails the test when a name is looked up with the window closed or
// a tunnel is started with it open.
type fakeWindow struct {
	t *testing.T

	mu         sync.Mutex
	isOpen     bool
	log        []string
	openErr    error
	closeFails int // how many times close fails
	answer     func(ctx context.Context, host string) ([]netip.Addr, error)
}

func (w *fakeWindow) note(what string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.isOpen && what == "up" {
		w.t.Error("a tunnel was started while DNS may leave")
	}
	w.log = append(w.log, what)
}

func (w *fakeWindow) open(context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.log = append(w.log, "open")
	w.isOpen = true // a failed open may have set the rule
	return w.openErr
}

func (w *fakeWindow) close(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil {
		w.t.Error("the window is closed with a context that has ended")
	}
	if w.closeFails > 0 {
		w.closeFails--
		w.log = append(w.log, "close failed")
		return errors.New("nft failed")
	}
	w.log = append(w.log, "close")
	w.isOpen = false
	return nil
}

func (w *fakeWindow) lookup(ctx context.Context, _, host string) ([]netip.Addr, error) {
	w.mu.Lock()
	if !w.isOpen {
		w.t.Error("a name was looked up with the window closed")
	}
	w.log = append(w.log, "lookup "+host)
	answer := w.answer
	w.mu.Unlock()
	return answer(ctx, host)
}

// events returns the log and whether DNS may leave.
func (w *fakeWindow) events() (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.log, ", "), w.isOpen
}
