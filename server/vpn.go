package server

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/sandbox"
)

// The VPN controller decides on which route all tasks and the panel itself send
// their traffic, and keeps the panel (egressroute), the runner (SetEgressRoute) and
// the tunnel (artex-vpn) in line with that decision.
//
// Concurrency: vpnController.own is held by whoever changes the route: a request,
// or one round of the poller. Every change follows the same order: panel, runner,
// open connections, tunnel. There is one call of SetEgressRoute at a time, with the
// route of that moment (vpnSend). It runs on its own, and the owner and all commands
// that need it wait for its result: the owner for at most vpnRunnerTimeout, and only
// when it changes the route. A retry of the poller is not waited for. Readers copy
// vpnState.
//
// Lock order: own, Manager.globalProxyMu, mu.

const (
	vpnPollEvery     = time.Second
	vpnIdlePollEvery = 10 * time.Second // no profile active and no answer
	vpnRetryAfter    = 5 * time.Second  // a runner or container that refused
	vpnMaxFails      = 3                // failed polls until the state is error
	vpnMaxSamples    = 600

	vpnHealthEvery    = 15 * time.Second
	vpnHealthTimeout  = 3 * time.Second
	vpnRunnerTimeout  = 45 * time.Second // the runner takes up to 30 s to remove old proxies
	vpnExitIPEvery    = 5 * time.Minute
	vpnExitIPRetry    = 30 * time.Second
	vpnExitIPFallback = "https://api.ipify.org"

	// vpnNoInstance names a container that has never answered. The runner needs a
	// name to go on the route "vpn", which then blocks.
	vpnNoInstance = "unknown"
)

// decideRoute reports whether traffic takes the VPN, where it is blocked unless
// the tunnel is up.
func decideRoute(active bool, st vpnapi.State, o pgdb.VPNOptions) (vpn bool) {
	switch {
	case o.Lockdown:
		return true
	case !active:
		return false
	case o.KillSwitch:
		return true
	}
	return st == vpnapi.StateConnecting || st == vpnapi.StateConnected
}

// vpnRefusal is why a request cannot be done now. Its text is fixed.
type vpnRefusal string

func (e vpnRefusal) Error() string { return string(e) }

const (
	errVPNLockdown   = vpnRefusal("Lockdown is on: turn it off before you use a proxy.")
	errVPNUnreadable = vpnRefusal("The stored VPN settings could not be read, so traffic is blocked.")
	errVPNProxy      = vpnRefusal("The stored global proxy cannot be used, so traffic is blocked. Clear it in the settings.")
	errVPNAgents     = vpnRefusal("The agents could not be switched to the global proxy, so traffic is blocked. ARTEX tries again by itself. If this stays, set another LLM profile as active or restart ARTEX.")
	errVPNNeedsLogin = vpnRefusal("This profile needs a user name and a password.")
	errVPNNoSandbox  = vpnRefusal("Lockdown needs ARTEX_SANDBOX=required: without it commands can ignore the VPN.")
)

const (
	msgVPNNoAnswer     = "The artex-vpn container does not answer. Check that it runs."
	msgVPNWrongToken   = "The artex-vpn container refuses the token: ARTEX_VPN_TOKEN differs between the containers."
	msgVPNRefused      = "The artex-vpn container refused the profile."
	msgVPNProfile      = "The stored profile could not be read."
	msgVPNRunner       = "The sandbox runner has not confirmed the new route yet. Commands that are already running may still use the old route. New ones wait or fail."
	msgVPNRunnerSilent = "The sandbox runner does not answer."
	msgVPNRunnerProxy  = "ARTEX_EGRESS_UPSTREAM_PROXY is set on the sandbox runner: it and the VPN cannot be used together."
	msgVPNRunnerOld    = "The sandbox runner cannot use the VPN. Update it and set ARTEX_VPN_TOKEN for it too. Kubernetes is not supported."
)

type vpnContainer interface {
	Connect(ctx context.Context, r vpnapi.ConnectRequest) error
	Disconnect(ctx context.Context) error
	Status(ctx context.Context) (vpnapi.Status, error)
}

type vpnRunner interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	SetEgressRoute(ctx context.Context, r sandbox.EgressRoute) error
}

type vpnSample struct {
	T  int64 `json:"t"` // unix ms
	Rx int64 `json:"rx_bps"`
	Tx int64 `json:"tx_bps"`
}

type vpnProfileRef struct {
	ID    int64  `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

// vpnState is what the controller knows. Its slices and pointers are replaced or
// appended to, never changed in place, so a copy can be read without a lock.
type vpnState struct {
	loaded bool // active and opts are those of the database
	active *vpnProfileRef
	opts   pgdb.VPNOptions

	tunnel  vpnapi.State // of the active profile
	err     string       // why the tunnel is not up
	pending bool         // artex-vpn has still to be told to connect
	refused bool         // it did not accept the profile

	last     vpnapi.Status // of the last successful poll
	instance string        // of artex-vpn, "" before its first answer
	fails    int           // polls without an answer since the last one
	pollErr  string

	exitIP  string
	exitDue time.Time

	// hide removes the login of the active profile from texts of artex-vpn, which
	// has already done so itself. nil until the profile was read.
	hide *strings.Replacer

	samples []vpnSample

	route        sandbox.EgressRoute // of the runner
	synced       bool                // the runner confirmed route
	open         bool                // commands may still go direct: no VPN route was confirmed since
	sendErr      error               // of the last try, nil once confirmed
	sendAfter    time.Time           // no new try before
	runnerReason string              // why the runner cannot use the VPN
}

// through reports whether traffic takes the VPN. Unknown state does.
func (s *vpnState) through() bool {
	return !s.loaded || decideRoute(s.active != nil, s.tunnel, s.opts)
}

// vpnStore is the part of the database that the controller uses.
type vpnStore interface {
	ActiveVPNProfile() (*pgdb.VPNProfile, error)
	GetVPNProfile(id int64) (pgdb.VPNProfile, error)
	ActivateVPNProfile(id int64) (pgdb.VPNProfile, error)
	DeactivateVPNProfiles() error
	GetVPNOptions() (pgdb.VPNOptions, error)
	SaveVPNOptions(o pgdb.VPNOptions) error
	GetSetting(key string) (string, bool, error)
}

type vpnController struct {
	pg     vpnStore
	token  string
	reason string // why the VPN cannot be used at all, "" if it can
	socks  *url.URL
	// container is nil when reason is set: artex-vpn is not asked then.
	container vpnContainer

	runner         vpnRunner // nil without one
	mode           string    // ARTEX_SANDBOX
	setRoute       func(egressroute.Route)
	closeUpstreams func()
	resetDials     func()
	// clearProxy applies in memory that the global proxy is gone. It reports
	// whether there was one.
	clearProxy func() bool
	// syncProxy applies the stored global proxy. It reports whether the one in memory
	// was another.
	syncProxy func() (bool, error)
	rebuild   func() error // rebuilds the agents after either
	probe     func(ctx context.Context, proxy, echo *url.URL) (ip, note string, err error)
	now       func() time.Time

	own         sync.Mutex // held by the owner of a change; guards the next lines
	panel       egressroute.Route
	sendNow     bool // wait for the runner, also right after a failure
	proxyGone   bool // rebuild is due
	agentsStale bool // agents may still have an older proxy: the route must not open
	nextConnect time.Time
	nextPoll    time.Time
	nextHealth  time.Time // only the poller uses it
	probing     bool
	sampled     time.Time

	mu   sync.Mutex
	st   vpnState
	send *vpnSend // the call of SetEgressRoute under way, nil if none

	life   context.Context // ends with stop
	die    context.CancelFunc
	cancel context.CancelFunc // of the poller
	wg     sync.WaitGroup
}

// newVPNController reads the environment and the database and sets the route of the
// panel. It runs before anything of the panel can connect, and before the token
// leaves the environment (ScrubSecretEnv).
func newVPNController(pg *pgdb.DB) *vpnController {
	c := &vpnController{
		pg: pg, token: os.Getenv(vpnapi.EnvToken),
		setRoute: egressroute.Set, closeUpstreams: func() {}, resetDials: func() {}, clearProxy: func() bool { return false },
		syncProxy: func() (bool, error) { return false, nil }, rebuild: func() error { return nil }, probe: probeThrough, now: time.Now, cancel: func() {}, sendNow: true,
	}
	c.life, c.die = context.WithCancel(context.Background())
	egressroute.SetEnabled(c.token != "")
	addr := cmp.Or(strings.TrimSpace(os.Getenv(vpnapi.EnvSocksAddr)), "artex-vpn:1080")
	host, port, addrErr := net.SplitHostPort(addr)
	switch tokenErr := vpnapi.CheckToken(c.token); {
	case c.token == "":
		c.reason = "The VPN is off: ARTEX_VPN_TOKEN is not set."
	case tokenErr != nil:
		c.reason = "ARTEX_VPN_TOKEN cannot be used: " + tokenErr.Error() + "."
	case addrErr != nil || host == "" || port == "":
		c.reason = "ARTEX_VPN_SOCKS_ADDR must be host:port."
	case os.Getenv("KUBERNETES_SERVICE_HOST") != "":
		c.reason = "The VPN is not available on Kubernetes."
	case os.Getenv(sandbox.EnvEgressUpstreamProxy) != "":
		c.reason = "ARTEX_EGRESS_UPSTREAM_PROXY is set: it and the VPN cannot be used together."
	default:
		c.socks = vpnapi.SocksURL(addr, c.token)
		c.container = vpnapi.NewClient(cmp.Or(strings.TrimSpace(os.Getenv(vpnapi.EnvControlURL)), "http://artex-vpn:8790"), c.token)
	}
	c.load()
	st := c.view()
	if c.token == "" {
		if left := st.ignored(); left != "" {
			log.Printf("[vpn] WARNING: %s but ARTEX_VPN_TOKEN is not set: the VPN is off and traffic leaves directly", left)
		}
		return c
	}
	if c.reason != "" {
		log.Printf("[vpn] not available: %s", c.reason)
	}
	c.panel = c.panelRoute(&st)
	c.setRoute(c.panel)
	// What the runner did before this start is unknown.
	c.edit(func(s *vpnState) { s.route, s.open = runnerRoute(s), true })
	if st.through() {
		log.Print("[vpn] traffic is blocked until the VPN is connected")
	}
	return c
}

// ignored names what a missing token leaves without effect.
func (s *vpnState) ignored() string {
	switch {
	case !s.loaded:
		return "the stored VPN settings could not be read,"
	case s.active != nil:
		return "a VPN profile is active"
	case s.opts.Lockdown:
		return "Lockdown is on"
	}
	return ""
}

// view returns a copy of the state.
func (c *vpnController) view() vpnState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

func (c *vpnController) edit(change func(*vpnState)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(&c.st)
}

// load reads the active profile and the options. What it cannot read stays
// unknown, which blocks, and the poller tries again. Without a profile the global
// proxy counts, and a write of it can have been unclear: it is applied before the
// caller can open the route.
func (c *vpnController) load() {
	p, err := c.pg.ActiveVPNProfile()
	var opts pgdb.VPNOptions
	if err == nil {
		opts, err = c.pg.GetVPNOptions()
	}
	if err == nil && p == nil && c.token != "" {
		err = c.followProxy()
	}
	if err != nil {
		why := errVPNUnreadable
		_ = errors.As(err, &why)
		if c.view().pollErr != string(why) {
			log.Printf("[vpn] apply the stored settings: %v", err)
		}
		c.edit(func(s *vpnState) {
			s.loaded, s.tunnel, s.pollErr = false, vpnapi.StateDisconnected, string(why)
		})
		return
	}
	c.edit(func(s *vpnState) {
		known := s.loaded && s.active != nil && p != nil && s.active.ID == p.ID
		s.loaded, s.opts, s.pollErr = true, opts, ""
		if known {
			return // keep what is known about its tunnel
		}
		s.leave()
		if p != nil {
			s.active = &vpnProfileRef{ID: p.ID, Label: p.Label, Kind: p.Kind}
			s.tunnel, s.hide = vpnapi.StateConnecting, nil
		}
	})
}

// followProxy brings the global proxy in memory, and the agents, which keep the one
// they were built with, in line with the stored one.
func (c *vpnController) followProxy() error {
	changed, err := c.syncProxy()
	c.agentsStale = c.agentsStale || changed
	if c.agentsStale {
		if c.rebuild() != nil { // it logs why
			return cmp.Or[error](err, errVPNAgents)
		}
		c.agentsStale = false
	}
	return err
}

// unloaded returns why the stored settings do not count yet.
func (s *vpnState) unloaded() error {
	return vpnRefusal(cmp.Or(s.pollErr, string(errVPNUnreadable)))
}

// leave forgets the active profile.
func (s *vpnState) leave() {
	s.active, s.tunnel, s.err = nil, vpnapi.StateDisconnected, ""
	s.pending, s.refused = false, false
	s.exitIP, s.exitDue, s.samples = "", time.Time{}, nil
}

// answers reports whether artex-vpn answered lately.
func (s *vpnState) answers() bool { return s.instance != "" && s.fails < vpnMaxFails }

func (c *vpnController) panelRoute(st *vpnState) egressroute.Route {
	if !st.loaded {
		// The switches of the LLM and the services are unknown too.
		return egressroute.Route{VPN: true, LLM: true, Services: true}
	}
	r := egressroute.Route{VPN: st.through(), LLM: st.opts.LLM, Services: st.opts.Services}
	if r.VPN && st.active != nil && st.answers() {
		r.Socks = c.socks
	}
	return r
}

func runnerRoute(st *vpnState) sandbox.EgressRoute {
	if !st.through() {
		return sandbox.EgressRoute{Mode: sandbox.RouteDirect}
	}
	return sandbox.EgressRoute{Mode: sandbox.RouteVPN, Instance: cmp.Or(st.instance, vpnNoInstance)}
}

// attach connects the controller with the rest of the server. It runs before any
// task can.
func (c *vpnController) attach(runner SandboxClient, mode string, closeUpstreams, resetDials func(), clearProxy func() bool, syncProxy func() (bool, error), rebuild func() error) {
	c.runner, _ = runner.(vpnRunner)
	c.mode, c.closeUpstreams, c.resetDials, c.clearProxy = mode, closeUpstreams, resetDials, clearProxy
	c.syncProxy, c.rebuild = syncProxy, rebuild
	if c.runner != nil {
		c.edit(func(s *vpnState) { s.runnerReason = msgVPNRunnerSilent })
	}
}

// start runs the poller until ctx or stop ends it. Without a token there is none.
func (c *vpnController) start(ctx context.Context) {
	if c.token == "" {
		return
	}
	ctx, c.cancel = context.WithCancel(ctx)
	c.wg.Go(func() {
		ticker := time.NewTicker(vpnPollEvery)
		defer ticker.Stop()
		for ctx.Err() == nil {
			c.tick(ctx)
			select {
			case <-ticker.C:
			case <-ctx.Done():
			}
		}
	})
}

// stop ends the poller and waits for it. The route stays as it is.
func (c *vpnController) stop() {
	c.cancel()
	c.die()
	c.wg.Wait()
}

// tick is one round of the poller.
func (c *vpnController) tick(ctx context.Context) {
	if c.token == "" {
		return
	}
	if now := c.now(); !now.Before(c.nextHealth) {
		c.nextHealth = now.Add(vpnHealthEvery)
		_ = c.checkRunner(ctx)
	}
	c.own.Lock()
	defer c.release()
	if !c.view().loaded {
		c.load()
	}
	newTunnel := false
	if c.container == nil {
		c.edit(func(s *vpnState) { s.fails = vpnMaxFails; s.noAnswer(c.reason) })
	} else if now := c.now(); !now.Before(c.nextPoll) {
		status, err := c.container.Status(ctx)
		if ctx.Err() != nil {
			return
		}
		newTunnel = c.observe(status, err)
		if st := c.view(); st.active == nil && st.fails >= vpnMaxFails {
			c.nextPoll = now.Add(vpnIdlePollEvery)
		}
		if st := c.view(); err == nil && st.loaded && st.active == nil && status.State != vpnapi.StateDisconnected {
			_ = c.container.Disconnect(ctx) // the next round tries again
		}
	}
	if st := c.view(); st.active != nil && st.hide == nil {
		if p, err := c.pg.GetVPNProfile(st.active.ID); err == nil {
			c.edit(func(s *vpnState) { s.hide = hideLogin(p) })
		}
	}
	c.settle(ctx, newTunnel)
	c.checkExitIP(ctx)
}

// noAnswer records a poll without an answer. A single one means nothing: the
// tunnel may be fine.
func (s *vpnState) noAnswer(text string) {
	if s.fails < vpnMaxFails || !s.loaded {
		return
	}
	s.pollErr = text
	if s.active != nil {
		s.tunnel, s.err, s.exitIP, s.exitDue = vpnapi.StateError, text, "", time.Time{}
	}
}

// observe takes in what a poll found. It reports whether the tunnel changed behind
// the same address.
func (c *vpnController) observe(status vpnapi.Status, err error) (newTunnel bool) {
	now := c.now()
	c.edit(func(s *vpnState) {
		if err != nil {
			s.fails++
			s.noAnswer(vpnErrorText(err))
			return
		}
		before := s.last
		newTunnel = s.instance != "" && s.instance != status.Instance
		s.fails, s.instance, s.last = 0, status.Instance, status
		if !s.loaded {
			return
		}
		s.pollErr = ""
		if s.active == nil {
			return
		}
		if newTunnel {
			s.refused = false
		}
		switch mine := status.ProfileID == s.active.ID && status.State != vpnapi.StateDisconnected; {
		case s.pending:
			s.tunnel = vpnapi.StateConnecting
		case mine:
			s.tunnel, s.err = status.State, status.Error
		case !s.refused:
			s.tunnel, s.err, s.pending = vpnapi.StateConnecting, "", true
		}
		sameTunnel := before.Since != nil && status.Since != nil && before.Since.Equal(*status.Since) && !newTunnel
		if s.tunnel != vpnapi.StateConnected || !sameTunnel {
			s.exitIP, s.exitDue = "", time.Time{}
		}
		s.sample(now, now.Sub(c.sampled), before, status, sameTunnel)
	})
	if err == nil {
		c.sampled = now
	}
	return newTunnel
}

// sample adds the speed since the last poll, in bits per second.
func (s *vpnState) sample(now time.Time, passed time.Duration, before, after vpnapi.Status, sameTunnel bool) {
	rate := func(from, to uint64) int64 {
		if !sameTunnel || to < from || passed <= 0 {
			return 0
		}
		return int64(float64(to-from) * 8 / passed.Seconds())
	}
	s.samples = append(s.samples, vpnSample{T: now.UnixMilli(), Rx: rate(before.RxBytes, after.RxBytes), Tx: rate(before.TxBytes, after.TxBytes)})
	if n := len(s.samples); n > vpnMaxSamples {
		s.samples = s.samples[n-vpnMaxSamples:]
	}
}

// vpnErrorText is the fixed text for an error of artex-vpn. The error itself can
// name servers of this network.
func vpnErrorText(err error) string {
	var answer *vpnapi.AnswerError
	switch {
	case !errors.As(err, &answer):
		return msgVPNNoAnswer
	case answer.Status == http.StatusUnauthorized:
		return msgVPNWrongToken
	}
	return cmp.Or(answer.Text, msgVPNRefused)
}

// settle brings the route and then the tunnel in line with the state. The caller
// holds own.
func (c *vpnController) settle(ctx context.Context, newTunnel bool) {
	if c.token == "" {
		return
	}
	c.apply(ctx, newTunnel)
	st := c.view()
	// A container that does not answer the polls is asked once, for a new request:
	// each try can take 10 s, and others wait for own.
	worthIt := st.fails < vpnMaxFails || c.nextConnect.IsZero()
	if st.active != nil && st.pending && st.synced && c.container != nil && worthIt && !c.now().Before(c.nextConnect) {
		c.connectTunnel(ctx, st.active.ID)
		c.apply(ctx, false) // a refusal can change the route
	}
}

// apply moves the panel, then the runner, then closes the connections that are
// still on the old route.
func (c *vpnController) apply(ctx context.Context, newTunnel bool) {
	st := c.view()
	moved := newTunnel
	if next := c.panelRoute(&st); next != c.panel {
		moved = moved || next.VPN != c.panel.VPN || next.Socks != c.panel.Socks
		if next.VPN != c.panel.VPN {
			log.Printf("[vpn] route: through the VPN %v (tunnel %s)", next.VPN, st.tunnel)
		}
		c.setRoute(next)
		c.panel = next
	}
	if st.loaded && st.active != nil && c.clearProxy() {
		// The store has cleared the proxy with the activation. In memory it goes only
		// now: before the panel was on the VPN, its traffic would have left directly.
		c.proxyGone = true
	}
	want := runnerRoute(&st)
	wait := c.sendNow || want != st.route
	moved = moved || want != st.route
	c.edit(func(s *vpnState) {
		if want != s.route {
			s.route, s.synced, s.sendErr = want, false, nil
		}
		if wait {
			s.sendAfter = time.Time{}
		}
	})
	c.sendNow = false
	if wait {
		sctx, cancel := context.WithTimeout(ctx, vpnRunnerTimeout)
		_, _ = c.sendRoute(sctx) // its result is part of the state
		cancel()
	} else {
		_, _, _ = c.joinSend() // a retry; a later round sees the result
	}
	if moved {
		c.resetDials()
		c.closeUpstreams()
	}
}

// connectTunnel tells artex-vpn to connect profile id.
func (c *vpnController) connectTunnel(ctx context.Context, id int64) {
	c.nextConnect = c.now().Add(vpnRetryAfter)
	p, err := c.pg.GetVPNProfile(id)
	var dns []netip.Addr
	if err == nil {
		dns, err = parseVPNDNS(p.DNS)
	}
	if err != nil {
		log.Printf("[vpn] read profile %d: %v", id, err)
		c.edit(func(s *vpnState) { s.err = msgVPNProfile })
		return
	}
	err = c.container.Connect(ctx, vpnapi.ConnectRequest{ProfileID: id, Config: p.Config, Username: p.Username, Password: p.Password, DNS: dns})
	var answer *vpnapi.AnswerError
	refused := errors.As(err, &answer) && answer.Status >= 400 && answer.Status < 500 && answer.Status != http.StatusUnauthorized
	c.edit(func(s *vpnState) {
		switch {
		case err == nil:
			s.pending, s.tunnel, s.err = false, vpnapi.StateConnecting, ""
		case refused:
			// The same file would be refused again.
			s.pending, s.refused, s.tunnel, s.err = false, true, vpnapi.StateError, vpnErrorText(err)
		default:
			s.err = vpnErrorText(err)
		}
	})
	if refused {
		_ = c.container.Disconnect(ctx) // the tunnel of the previous profile
	}
}

// vpnSend is one call of SetEgressRoute. Everybody who needs the route waits for the
// same call and takes its result.
type vpnSend struct {
	route sandbox.EgressRoute
	done  chan struct{}
	// Set before done is closed:
	err     error
	current bool // route was still the route when the call ended
}

// joinSend returns the call that is under way, or starts one. It returns nil and the
// result if none is needed: the runner has confirmed the route, or has failed to
// take it just now.
func (c *vpnController) joinSend() (*vpnSend, sandbox.EgressRoute, error) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.send != nil:
		return c.send, c.st.route, nil
	case c.st.synced:
		return nil, c.st.route, nil
	case now.Before(c.st.sendAfter):
		return nil, c.st.route, c.st.sendErr
	}
	if c.st.route.Mode == sandbox.RouteDirect {
		c.st.open = true
	}
	send := &vpnSend{route: c.st.route, done: make(chan struct{})}
	c.send = send
	go c.runSend(send)
	return send, send.route, nil
}

// runSend makes the call. It depends on no caller, who can go away.
func (c *vpnController) runSend(send *vpnSend) {
	defer close(send.done)
	send.err = c.tellRunner(c.life, send.route)
	now, news := c.now(), false
	c.edit(func(s *vpnState) {
		c.send = nil
		send.current = s.route == send.route
		if !send.current || c.life.Err() != nil {
			return
		}
		news = send.err != nil && s.sendErr == nil
		s.synced, s.sendErr, s.sendAfter = send.err == nil, send.err, time.Time{}
		if send.err != nil {
			s.sendAfter = now.Add(vpnRetryAfter)
		} else if send.route.Mode == sandbox.RouteVPN {
			s.open = false
		}
	})
	if news {
		log.Printf("[vpn] the sandbox runner did not take the route %q: %s", send.route.Mode, c.redact(send.err.Error()))
	}
}

// sendRoute waits until the runner has the current route, which it returns, or has
// failed to take it.
func (c *vpnController) sendRoute(ctx context.Context) (sandbox.EgressRoute, error) {
	for {
		send, route, err := c.joinSend()
		if send == nil {
			return route, err
		}
		select {
		case <-send.done:
		case <-ctx.Done():
			return route, ctx.Err()
		}
		if send.current {
			return send.route, send.err
		}
	}
}

func (c *vpnController) tellRunner(ctx context.Context, r sandbox.EgressRoute) error {
	if c.runner == nil {
		if c.mode == sandbox.ModeRequired {
			return fmt.Errorf("%w: the runner knows no egress routes", sandbox.ErrRunnerUnavailable)
		}
		return nil // commands run on this host
	}
	ctx, cancel := context.WithTimeout(ctx, vpnRunnerTimeout)
	defer cancel()
	err := c.runner.SetEgressRoute(ctx, r)
	if r.Mode == sandbox.RouteDirect && errors.Is(err, sandbox.ErrNotFound) {
		return nil // an older runner has no other route
	}
	return err
}

// TaskRoute implements agent.EgressRoutes. Before a request goes out on the route
// "vpn" the runner has confirmed it: an older one would ignore the route of the
// request and go direct.
func (c *vpnController) TaskRoute(ctx context.Context) (*sandbox.EgressRoute, error) {
	if st := c.view(); st.synced || st.route.Mode == sandbox.RouteDirect {
		return &st.route, nil
	}
	route, err := c.sendRoute(ctx)
	switch {
	case errors.Is(err, sandbox.ErrNotFound), errors.Is(err, sandbox.ErrBadRequest):
		return nil, fmt.Errorf("%w: the runner did not take the route through the VPN", sandbox.ErrEgressRoute)
	case err != nil:
		return nil, err
	}
	return &route, nil
}

// Resync implements agent.EgressRoutes.
func (c *vpnController) Resync(ctx context.Context) error {
	c.edit(func(s *vpnState) { s.synced = false })
	_, err := c.sendRoute(ctx)
	return err
}

// checkRunner asks the runner whether it can use the VPN and returns why not.
func (c *vpnController) checkRunner(ctx context.Context) error {
	if c.runner == nil {
		return nil
	}
	hctx, cancel := context.WithTimeout(ctx, vpnHealthTimeout)
	defer cancel()
	h, err := c.runner.Health(hctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	reason := ""
	switch {
	case err != nil:
		reason = msgVPNRunnerSilent
	case h.VPNSupported:
	case h.EgressUpstreamProxyConfigured:
		reason = msgVPNRunnerProxy
	default:
		reason = msgVPNRunnerOld
	}
	c.edit(func(s *vpnState) {
		s.runnerReason = reason
		if err == nil && !h.VPNSupported && s.route.Mode == sandbox.RouteVPN {
			s.synced, s.open = false, true // another runner than the one that confirmed the route
		}
	})
	if reason != "" {
		return vpnRefusal(reason)
	}
	return nil
}

// confirmed reports whether the runner is on the route of st. Without a runner there
// is nothing to confirm.
func (c *vpnController) confirmed(st *vpnState) bool {
	if c.token == "" || c.runner == nil && c.mode != sandbox.ModeRequired {
		return true
	}
	return st.synced && st.route == runnerRoute(st)
}

// unavailable returns why no VPN can be connected, "" if one can.
func (c *vpnController) unavailable(st *vpnState) string {
	switch {
	case c.token == "" && st.ignored() != "":
		return c.reason + " Note: " + st.ignored() + ", but traffic leaves directly."
	case c.reason != "":
		return c.reason
	case c.mode != sandbox.ModeRequired && c.mode != sandbox.ModeOff:
		return "The VPN needs ARTEX_SANDBOX to be required or off."
	case c.mode == sandbox.ModeRequired && c.runner == nil:
		return msgVPNRunnerOld
	}
	return st.runnerReason
}

// usable returns why the VPN cannot be used now. It asks the runner.
func (c *vpnController) usable(ctx context.Context) error {
	if c.reason == "" {
		if err := c.checkRunner(ctx); err != nil {
			return err
		}
	}
	st := c.view()
	if reason := c.unavailable(&st); reason != "" {
		return vpnRefusal(reason)
	}
	if !st.loaded {
		return st.unloaded()
	}
	return nil
}

// begin makes the caller the owner of the route until it calls end. The change then
// runs to its end even if the client goes away.
func (c *vpnController) begin(ctx context.Context) (_ context.Context, end func(), err error) {
	c.own.Lock()
	if err := ctx.Err(); err != nil {
		c.own.Unlock()
		return nil, nil, err
	}
	if !c.view().loaded {
		c.load()
	}
	return context.WithoutCancel(ctx), c.release, nil
}

// release gives own back. Agents are rebuilt after that, as it can take a while.
func (c *vpnController) release() {
	gone := c.proxyGone
	c.proxyGone = false
	c.own.Unlock()
	if gone {
		// The VPN takes the place of a proxy that an agent still has.
		_ = c.rebuild()
	}
}

// storeFailed handles an error of a write. The database may have stored it all the
// same, when only the answer got lost: what it holds now counts.
func (c *vpnController) storeFailed(ctx context.Context, err error) error {
	for _, refused := range []error{sql.ErrNoRows, pgdb.ErrVPNProfileInvalid, pgdb.ErrVPNProfileLimit, pgdb.ErrVPNProfileActive} {
		if errors.Is(err, refused) {
			return err
		}
	}
	before := c.view().active
	c.load()
	after := c.view().active
	c.sendNow = true
	c.settle(ctx, after != nil && after != before) // load keeps the profile it knows
	return err
}

// connect makes profile id the active one and starts its tunnel. Traffic is blocked
// before the tunnel is asked for. What fails after the profile was stored is part of
// the status, and the poller goes on trying.
func (c *vpnController) connect(ctx context.Context, id int64) error {
	ctx, end, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer end()
	if err := c.usable(ctx); err != nil {
		return err
	}
	p, err := c.pg.GetVPNProfile(id)
	if err != nil {
		return err
	}
	if p.NeedsLogin && (p.Username == "" || p.Password == "") {
		return errVPNNeedsLogin
	}
	if p, err = c.pg.ActivateVPNProfile(id); err != nil {
		return c.storeFailed(ctx, err)
	}
	c.edit(func(s *vpnState) {
		s.leave()
		s.active = &vpnProfileRef{ID: p.ID, Label: p.Label, Kind: p.Kind}
		s.tunnel, s.pending, s.hide = vpnapi.StateConnecting, true, hideLogin(p)
	})
	c.sendNow, c.nextConnect, c.nextPoll = true, time.Time{}, time.Time{}
	c.settle(ctx, true)
	return nil
}

// disconnect stops the tunnel and leaves the VPN. Under Lockdown traffic stays
// blocked.
func (c *vpnController) disconnect(ctx context.Context) error {
	ctx, end, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer end()
	c.stopTunnel(ctx)
	if err := c.pg.DeactivateVPNProfiles(); err != nil {
		return c.storeFailed(ctx, err)
	}
	c.load() // a global proxy can be stored, which counts now
	c.sendNow = true
	c.settle(ctx, false)
	return nil
}

// stopTunnel stops the tunnel if there is one. The poller repeats it when the
// container does not answer now.
func (c *vpnController) stopTunnel(ctx context.Context) {
	if c.container == nil || c.view().active == nil {
		return
	}
	if err := c.container.Disconnect(ctx); err != nil {
		log.Printf("[vpn] stop the tunnel: %s", vpnErrorText(err))
	}
}

// vpnOptionsEdit is a partial change: a nil field keeps its value.
type vpnOptionsEdit struct {
	KillSwitch *bool `json:"kill_switch"`
	Lockdown   *bool `json:"lockdown"`
	LLM        *bool `json:"llm"`
	Services   *bool `json:"services"`
}

func (c *vpnController) setOptions(ctx context.Context, edit vpnOptionsEdit) error {
	ctx, end, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer end()
	st := c.view()
	if !st.loaded {
		return st.unloaded()
	}
	next := st.opts
	setIfPresent(&next.KillSwitch, edit.KillSwitch)
	setIfPresent(&next.Lockdown, edit.Lockdown)
	setIfPresent(&next.LLM, edit.LLM)
	setIfPresent(&next.Services, edit.Services)
	if next.Lockdown && !st.opts.Lockdown {
		if c.mode != sandbox.ModeRequired {
			return errVPNNoSandbox
		}
		if err := c.usable(ctx); err != nil {
			return err
		}
	}
	if err := c.pg.SaveVPNOptions(next); err != nil {
		return c.storeFailed(ctx, err)
	}
	c.edit(func(s *vpnState) { s.opts = next })
	c.sendNow = true
	c.settle(ctx, false)
	return nil
}

// withProxy runs save, which stores and applies a global proxy. The store then
// deactivates the VPN profile, so its tunnel is stopped and the route changed.
// Lockdown refuses it if isNew reports that the proxy is not the stored one. The
// settings page sends that one along with other changes, and it stays without effect.
// c may be nil.
func (c *vpnController) withProxy(ctx context.Context, isNew func() (bool, error), save func() error) error {
	if c == nil {
		return save()
	}
	ctx, end, err := c.begin(ctx)
	if err != nil {
		return err
	}
	defer end()
	if st := c.view(); c.token != "" && (!st.loaded || st.opts.Lockdown) {
		switch changes, err := isNew(); {
		case err != nil:
			return err
		case changes && !st.loaded:
			return st.unloaded()
		case changes:
			return errVPNLockdown
		}
	}
	// save can fail after it has stored the proxy: the database decides.
	saveErr := save()
	if c.view().active == nil {
		if saveErr != nil && c.token != "" {
			// No VPN is given up here: if this fails too, traffic stays as it was.
			if err := c.followProxy(); err != nil {
				log.Printf("[vpn] apply the stored global proxy: %v", err)
			}
		}
		return saveErr
	}
	p, err := c.pg.ActiveVPNProfile()
	if p != nil {
		return saveErr
	}
	if err == nil {
		c.stopTunnel(ctx)
	}
	c.agentsStale = true // load rebuilds them before the route opens; the caller does it only after
	c.load()
	c.sendNow = true
	c.settle(ctx, false)
	return saveErr
}

// renamed shows the new label of the active profile.
func (c *vpnController) renamed(p pgdb.VPNProfile) {
	c.edit(func(s *vpnState) {
		if s.active != nil && s.active.ID == p.ID {
			s.active = &vpnProfileRef{ID: p.ID, Label: p.Label, Kind: p.Kind}
		}
	})
}

// checkExitIP asks an echo service for the address the tunnel gives, through the
// SOCKS server only. The caller holds own; the question runs on its own.
func (c *vpnController) checkExitIP(ctx context.Context) {
	st := c.view()
	now := c.now()
	if c.probing || st.active == nil || st.tunnel != vpnapi.StateConnected || !st.through() || now.Before(st.exitDue) {
		return
	}
	raw, _, err := c.pg.GetSetting(settingProxyCheckURL)
	echo, badURL := validateProxyCheckURL(raw)
	if err != nil || badURL != nil {
		return
	}
	if echo == nil {
		echo, _ = url.Parse(vpnExitIPFallback)
	}
	c.probing = true
	c.wg.Go(func() {
		pctx, cancel := context.WithTimeout(ctx, proxyCheckTimeout)
		defer cancel()
		ip, _, _ := c.probe(pctx, c.socks, echo) // "" unless the answer was an address
		c.edit(func(s *vpnState) {
			if s.tunnel != vpnapi.StateConnected || s.instance != st.instance || s.last.Since == nil || st.last.Since == nil || !s.last.Since.Equal(*st.last.Since) {
				return // of an earlier tunnel
			}
			s.exitIP, s.exitDue = ip, now.Add(vpnExitIPEvery)
			if ip == "" {
				s.exitDue = now.Add(vpnExitIPRetry)
			}
		})
		c.own.Lock()
		defer c.own.Unlock()
		c.probing = false
	})
}

// hideLogin returns what removes the login of p from a text. Very short values stay:
// they would take parts of other words with them.
func hideLogin(p pgdb.VPNProfile) *strings.Replacer {
	var pairs []string
	for _, v := range []string{p.Password, p.Username} {
		if len(v) >= 4 {
			pairs = append(pairs, v, "[redacted]")
		}
	}
	return strings.NewReplacer(pairs...)
}

// redact removes the token and the login of the active profile from text.
func (c *vpnController) redact(text string) string {
	if c.token != "" {
		text = strings.ReplaceAll(text, c.token, "[redacted]")
	}
	if hide := c.view().hide; hide != nil {
		text = hide.Replace(text)
	}
	return text
}
