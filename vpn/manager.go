package vpn

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

// maxCredentialBytes is what one quoted argument of OpenVPN's management
// interface can hold.
const maxCredentialBytes = 255

// retryDelays are the pauses between attempts; the last one repeats.
var retryDelays = []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}

// Errors of Connect. Their texts are fixed and may be shown.
var (
	errBadConfig  = errors.New("The VPN file is not valid.")
	errNeedsLogin = errors.New(faultNeedsLogin.Text)
	errBadLogin   = errors.New("The username or password is too long or contains a control character.")
	errBadDNS     = errors.New("A DNS server address is not valid.")
	errClosing    = errors.New("The VPN service is shutting down.")
)

// Manager owns the one tunnel of the service and its state.
type Manager struct {
	newTunnel func(vpnconf.Kind) Tunnel
	// dialer returns a Dialer whose sockets can only use the device.
	dialer func(device string) Dialer
	// lookup asks the resolver of the container, for which window lets DNS out.
	lookup   lookupFunc
	window   dnsWindow
	instance string

	mu       sync.Mutex
	closed   bool
	session  *session        // of the last Connect; nil after Disconnect
	attempt  *attempt        // of session, nil between attempts
	link     *link           // set exactly while state is connected
	teardown <-chan struct{} // closed once the last session has cleaned up
	state    vpnapi.State
	profile  int64
	since    time.Time
	errText  string
	book     logbook
	// lookingUp is set while DNS may leave the container. No link is opened then.
	lookingUp bool
}

// session is what one Connect started. It lasts until the next Connect or
// Disconnect.
type session struct {
	cfg        *vpnconf.Config
	user, pass string
	dns        []netip.Addr // of the request
	filter     *secretFilter
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{} // closed when its tunnel is gone
	wasUp      bool          // guarded by Manager.mu
}

// attempt is one use of a Tunnel. Its identity tells events of the current
// tunnel from those of one that was replaced.
type attempt struct {
	tunnel Tunnel        // nil while the server is looked up
	fault  *Fault        // guarded by Manager.mu
	ended  chan struct{} // closed when fault is set
}

// NewManager returns a Manager in the state disconnected.
func NewManager(newTunnel func(vpnconf.Kind) Tunnel) *Manager {
	return &Manager{
		newTunnel: newTunnel,
		dialer:    deviceDialer,
		lookup:    containerLookup,
		window:    firewallWindow{},
		instance:  rand.Text(),
		state:     vpnapi.StateDisconnected,
	}
}

// Connect validates the request and then brings the tunnel up in the
// background, in place of the current one. When it returns without an error,
// the relays of the old tunnel are closed and traffic is blocked until the new
// tunnel is up. Its errors have fixed texts.
func (m *Manager) Connect(req vpnapi.ConnectRequest) error {
	s, err := newSession(req)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		s.cancel()
		return errClosing
	}
	previous := m.teardown
	m.stopLocked()
	m.session, m.teardown = s, s.done
	m.state, m.profile, m.errText = vpnapi.StateConnecting, req.ProfileID, ""
	m.book.add("Connecting.")
	go m.run(s, previous)
	return nil
}

func newSession(req vpnapi.ConnectRequest) (*session, error) {
	cfg, err := vpnconf.Parse([]byte(req.Config))
	if err != nil {
		return nil, errBadConfig
	}
	s := &session{cfg: cfg, done: make(chan struct{})}
	if cfg.Kind == vpnconf.KindOpenVPN {
		if cfg.NeedsLogin && req.Username == "" {
			return nil, errNeedsLogin
		}
		if !validCredential(req.Username) || !validCredential(req.Password) {
			return nil, errBadLogin
		}
		s.user, s.pass = req.Username, req.Password
	}
	for _, ip := range req.DNS {
		if !ip.IsValid() || ip.Zone() != "" {
			return nil, errBadDNS
		}
		s.dns = append(s.dns, ip.Unmap())
	}
	s.filter = newSecretFilter(cfg, req.Username, req.Password)
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

func validCredential(s string) bool {
	return len(s) <= maxCredentialBytes && !strings.ContainsFunc(s, unicode.IsControl)
}

// Disconnect blocks traffic at once and then waits until the tunnel is
// removed or ctx ends. It can be repeated.
func (m *Manager) Disconnect(ctx context.Context) error {
	m.mu.Lock()
	if m.session != nil {
		m.stopLocked()
		m.state, m.profile, m.errText = vpnapi.StateDisconnected, 0, ""
		m.book.add("Disconnected.")
	}
	done := m.teardown
	m.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close disconnects and refuses further Connects.
func (m *Manager) Close(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return m.Disconnect(ctx)
}

// stopLocked blocks traffic and tells the current session to end.
func (m *Manager) stopLocked() {
	m.blockLocked()
	m.attempt = nil
	if m.session != nil {
		m.session.cancel()
		m.session = nil
	}
}

// blockLocked leaves the state connected: it closes every relayed connection.
func (m *Manager) blockLocked() {
	if m.link != nil {
		m.link.close()
		m.link = nil
	}
	m.since = time.Time{}
}

// run keeps the tunnel of s up until s ends or a fault is permanent.
func (m *Manager) run(s *session, previous <-chan struct{}) {
	defer close(s.done)
	defer s.cancel()
	if previous != nil {
		// Two tunnels must not share the device, the routes and the firewall.
		<-previous
	}
	failures := 0
	for s.ctx.Err() == nil {
		fault, wasUp := m.try(s)
		if fault == nil || fault.Permanent {
			return
		}
		if wasUp {
			failures = 0
		}
		delay := retryDelays[min(failures, len(retryDelays)-1)]
		failures++
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-s.ctx.Done():
			timer.Stop()
		}
	}
}

// try makes one attempt to connect. It returns why the attempt ended, or nil
// if s ended, and whether the tunnel had been connected.
func (m *Manager) try(s *session) (fault *Fault, wasUp bool) {
	a := &attempt{ended: make(chan struct{})}
	m.mu.Lock()
	if m.session != s {
		m.mu.Unlock()
		return nil, false
	}
	m.attempt = a
	m.mu.Unlock()
	if cfg, fault := m.withServerAddrs(s, a); fault != nil {
		m.fail(s, a, fault)
	} else {
		wasUp = m.runTunnel(s, a, cfg)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempt != a {
		return nil, wasUp
	}
	m.attempt = nil
	return a.fault, wasUp
}

// runTunnel runs a new tunnel from Up to Down and reports whether it had been
// connected.
func (m *Manager) runTunnel(s *session, a *attempt, cfg *vpnconf.Config) (wasUp bool) {
	a.tunnel = m.newTunnel(cfg.Kind)
	events := func(state vpnapi.State, text string) { m.event(s, a, state, text) }
	info, err := a.tunnel.Up(s.ctx, cfg, s.user, s.pass, events)
	if err != nil {
		var fault *Fault
		if !errors.As(err, &fault) {
			fault = faultConnect
		}
		m.fail(s, a, fault)
	} else if wasUp = m.connected(s, a, info); wasUp {
		select {
		case <-a.ended:
		case <-s.ctx.Done():
		}
	}
	if !m.removed(a.tunnel) {
		// The firewall may still let traffic to the old server out. The session
		// is not done until that is over: Disconnect and the next tunnel wait.
		m.retryCleanup("The tunnel could not be removed completely. Trying again.", func() bool { return m.removed(a.tunnel) })
	}
	return wasUp
}

func (m *Manager) removed(t Tunnel) bool {
	err := t.Down()
	if errors.Is(err, errRouteLeft) {
		m.note(errRouteLeft.Error())
		return true
	}
	return err == nil
}

// retryCleanup repeats undo, which has just failed, until it succeeds. Neither
// the end of the session nor Close stops it; Close waits only as long as its
// context allows.
func (m *Manager) retryCleanup(text string, undo func() bool) {
	for failures := 0; ; failures++ {
		m.note(text)
		time.Sleep(retryDelays[min(failures, len(retryDelays)-1)])
		if undo() {
			return
		}
	}
}

// note logs a fixed text. Unlike an event it does not depend on the attempt
// being the current one, so that a Disconnect or Connect that has to wait for a
// replaced one can show why.
func (m *Manager) note(text string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.book.add(text)
}

// event handles what the tunnel of a reports.
func (m *Manager) event(s *session, a *attempt, state vpnapi.State, text string) {
	switch state {
	case "":
		text = s.filter.clean(text)
		m.mu.Lock()
		if m.attempt == a {
			m.book.add(text)
		}
		m.mu.Unlock()
	case vpnapi.StateReconnecting, vpnapi.StateError:
		m.fail(s, a, &Fault{Text: s.filter.clean(text), Permanent: state == vpnapi.StateError})
	}
}

// fail ends a. Traffic is blocked when it returns. Only the first fault of the
// current attempt counts.
func (m *Manager) fail(s *session, a *attempt, fault *Fault) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempt != a || a.fault != nil {
		return
	}
	m.blockLocked()
	a.fault = fault
	close(a.ended)
	switch {
	case fault.Permanent:
		m.state = vpnapi.StateError
	case s.wasUp:
		m.state = vpnapi.StateReconnecting
	default:
		m.state = vpnapi.StateConnecting
	}
	m.errText = fault.Text
	m.book.add(fault.Text)
}

// connected opens the tunnel of a for traffic. It reports false if a has ended
// or has no DNS server.
func (m *Manager) connected(s *session, a *attempt, info Info) bool {
	dns := s.dns
	if len(dns) == 0 {
		dns = s.cfg.DNS
	}
	if len(dns) == 0 {
		dns = info.DNS
	}
	if len(dns) == 0 {
		m.fail(s, a, faultNoDNS)
		return false
	}
	l := newLink(info, dns, m.dialer(info.Device))
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempt != a || a.fault != nil || m.lookingUp {
		l.close()
		return false
	}
	m.link = l
	s.wasUp = true
	m.state, m.errText, m.since = vpnapi.StateConnected, "", time.Now().UTC()
	m.book.add("Connected.")
	if !slices.ContainsFunc(l.dns, l.carries) {
		m.book.add("The tunnel does not carry the address of the DNS server, so names cannot be looked up.")
	}
	return true
}

// current returns the link, or nil unless connected.
func (m *Manager) current() *link {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.link
}

// Status describes the tunnel. It holds no secrets.
func (m *Manager) Status() vpnapi.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := vpnapi.Status{
		Instance:  m.instance,
		State:     m.state,
		ProfileID: m.profile,
		Error:     m.errText,
		Log:       slices.Clone(m.book.lines),
	}
	if m.link != nil {
		since := m.since
		st.Since = &since
		st.TunnelIPs = slices.Clone(m.link.info.IPs)
		st.Server = m.link.info.Server
		st.DNS = slices.Clone(m.link.dns)
		// Under the lock, so that they are not those of the next tunnel.
		st.RxBytes, st.TxBytes = m.attempt.tunnel.Counters()
	}
	return st
}
