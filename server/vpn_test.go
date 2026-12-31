package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	vpnTestKey  = "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/aBcDE="
	vpnTestUser = "vpn-user-name-0001"
	vpnTestPass = "vpn-pass-word-0001"
	wgTestFile  = "[Interface]\nPrivateKey = " + vpnTestKey + "\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = " +
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.10:51820\n"
)

// vpnRig is a server with a VPN controller between fakes of artex-vpn and of
// artex-runner. Nothing runs in the background: the test calls tick.
type vpnRig struct {
	*testing.T
	s         *Server
	c         *vpnController
	container *fakeVPN
	runner    *fakeVPNRunner

	mu     sync.Mutex
	events []string
	now    time.Time
	proxy  []string // the global proxy at each change of the panel route
	socks  *routetest.VPN
}

func (r *vpnRig) event(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, fmt.Sprintf(format, args...))
}

// take returns the events since the last call.
func (r *vpnRig) take() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := strings.Join(r.events, ", ")
	r.events = nil
	return out
}

func (r *vpnRig) wantEvents(when, want string) {
	r.Helper()
	if got := r.take(); got != want {
		r.Errorf("%s: %q, want %q", when, got, want)
	}
}

// tick lets time pass and runs one round of the poller.
func (r *vpnRig) tick() {
	r.Helper()
	r.mu.Lock()
	r.now = r.now.Add(time.Minute)
	r.mu.Unlock()
	r.c.tick(r.Context())
	r.idle()
	r.c.wg.Wait()
}

// idle waits until no call of the runner is under way.
func (r *vpnRig) idle() {
	for {
		r.c.mu.Lock()
		send := r.c.send
		r.c.mu.Unlock()
		if send == nil {
			return
		}
		<-send.done
	}
}

type fakeVPN struct {
	rig *vpnRig
	mu  sync.Mutex
	st  vpnapi.Status
	err error // of every call
	// connectErr is the answer to Connect only.
	connectErr error
	connects   []vpnapi.ConnectRequest
}

func (f *fakeVPN) set(change func(*vpnapi.Status)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(&f.st)
}

func (f *fakeVPN) state(s vpnapi.State) {
	f.set(func(st *vpnapi.Status) {
		st.State, st.Since = s, nil
		if s == vpnapi.StateConnected {
			at := time.Date(2026, 12, 30, 1, 2, 3, 0, time.UTC)
			st.Since = &at
		}
	})
}

func (f *fakeVPN) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeVPN) Connect(_ context.Context, req vpnapi.ConnectRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rig.event("connect %s", f.rig.label(req.ProfileID))
	if err := errors.Join(f.err, f.connectErr); err != nil {
		return err
	}
	if !egressroute.Current().VPN {
		f.rig.Error("connect while the panel is not on the VPN")
	}
	f.connects = append(f.connects, req)
	f.st.State, f.st.ProfileID, f.st.Since, f.st.Error = vpnapi.StateConnecting, req.ProfileID, nil, ""
	return nil
}

func (f *fakeVPN) Disconnect(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rig.event("disconnect")
	if f.err != nil {
		return f.err
	}
	f.st.State, f.st.ProfileID, f.st.Since = vpnapi.StateDisconnected, 0, nil
	return nil
}

func (f *fakeVPN) Status(context.Context) (vpnapi.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st, f.err
}

type fakeVPNRunner struct {
	*stubSandboxClient
	rig    *vpnRig
	mu     sync.Mutex
	route  sandbox.EgressRoute
	err    error
	busy   bool
	during func() // called while a route is being set
}

func (f *fakeVPNRunner) SetEgressRoute(ctx context.Context, r sandbox.EgressRoute) error {
	f.mu.Lock()
	if f.busy {
		f.rig.Error("two route changes of the runner overlap")
	}
	f.busy = true
	err, during := f.err, f.during
	f.mu.Unlock()
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 31*time.Second {
		f.rig.Errorf("the runner gets only %v", time.Until(deadline))
	}
	f.rig.event("runner %s", strings.TrimSpace(r.Mode+" "+r.Instance))
	if during != nil {
		during()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.busy = false
	err = errors.Join(err, ctx.Err())
	if err == nil {
		f.route = r
	}
	return err
}

func (f *fakeVPNRunner) fail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (r *vpnRig) label(id int64) string {
	var label string
	_ = r.s.m.pg.QueryRow(`SELECT label FROM vpn_profiles WHERE id=$1`, id).Scan(&label)
	return label
}

type vpnRigOpts struct {
	token  *string // nil: a valid one
	mode   string  // default required
	before func(d *pgdb.DB)
}

func newVPNRig(t *testing.T, o vpnRigOpts) *vpnRig {
	t.Helper()
	skipWithoutDSN(t)
	r := &vpnRig{T: t, now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), socks: routetest.Start(t)}
	token := routetest.Token
	if o.token != nil {
		token = *o.token
	}
	t.Setenv(vpnapi.EnvToken, token)
	t.Setenv(vpnapi.EnvSocksAddr, r.socks.Socks.Host)
	t.Setenv(vpnapi.EnvControlURL, "http://127.0.0.1:1")

	d, err := pgdb.Open(mustDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	clean := func() {
		for _, q := range []string{`DELETE FROM vpn_profiles`, `DELETE FROM proxy_pool WHERE label LIKE 't-vpn-%'`,
			`DELETE FROM settings WHERE key LIKE 'vpn\_%' OR key IN ('global_proxy', 'proxy_check_url')`} {
			if _, err := d.Exec(q); err != nil {
				t.Error(err)
			}
		}
	}
	clean()
	t.Cleanup(func() { clean(); d.Close(); egressroute.SetEnabled(false) })
	r.container = &fakeVPN{rig: r, st: vpnapi.Status{Instance: "one", State: vpnapi.StateDisconnected}}
	r.runner = &fakeVPNRunner{rig: r, stubSandboxClient: &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, VPNSupported: true}}}
	r.start(o)
	return r
}

func mustDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Fatal(err)
	}
	return dsn
}

// start builds the server, as a start of the panel does.
func (r *vpnRig) start(o vpnRigOpts) {
	t := r.T
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	closeAll := func() {
		if !closed {
			closed = true
			m.Close()
		}
	}
	t.Cleanup(closeAll)
	if o.before != nil {
		// The secret key belongs to this process, so profiles are stored by it.
		o.before(m.pg)
		o.before = nil
		closeAll()
		egressroute.Set(egressroute.Route{})
		r.start(o)
		return
	}
	r.c = m.vpn
	if r.c.container != nil {
		r.c.container = r.container
	}
	r.c.now = func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.now
	}
	r.c.setRoute = func(route egressroute.Route) {
		switch {
		case !route.VPN:
			r.event("panel direct")
		case route.Socks == nil:
			r.event("panel blocked")
		default:
			r.event("panel vpn")
		}
		r.mu.Lock()
		r.proxy = append(r.proxy, m.GlobalProxy())
		r.mu.Unlock()
		egressroute.Set(route)
	}
	mode := o.mode
	if mode == "" {
		mode = sandbox.ModeRequired
	}
	var client SandboxClient
	if mode == sandbox.ModeRequired {
		client = r.runner
	}
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.s = New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithSandbox(client, mode))
	r.c.resetDials = func() { r.event("dials") }
	r.c.closeUpstreams = func() { r.event("close") }
}

func storeVPN(t testing.TB, d *pgdb.DB, label string) int64 {
	t.Helper()
	p, err := d.CreateVPNProfile(pgdb.VPNProfile{Label: label, Kind: "wireguard", Config: wgTestFile, Username: vpnTestUser, Password: vpnTestPass})
	if err != nil {
		t.Fatal(err)
	}
	return p.ID
}

func (r *vpnRig) request(method, path, body string) *httptest.ResponseRecorder {
	r.Helper()
	token, err := signJWT(r.s.jwtKey)
	if err != nil {
		r.Fatal(err)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.s.Handler().ServeHTTP(w, req)
	return w
}

// do sends a request and expects the status code. It returns the VPN status, if
// that is the answer.
func (r *vpnRig) do(code int, method, path, body string) vpnStatusDTO {
	r.Helper()
	w := r.request(method, path, body)
	if w.Code != code {
		r.Fatalf("%s %s: HTTP %d %s, want %d", method, path, w.Code, w.Body, code)
	}
	var out vpnStatusDTO
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func (r *vpnRig) status() vpnStatusDTO {
	r.Helper()
	return r.do(200, "GET", "/api/vpn/status", "")
}

func (r *vpnRig) connectPath(id int64) string { return fmt.Sprintf("/api/vpn/profiles/%d/connect", id) }

// connected brings profile id up.
func (r *vpnRig) connected(id int64) {
	r.Helper()
	r.do(200, "POST", r.connectPath(id), "")
	r.container.state(vpnapi.StateConnected)
	r.tick()
	if st := r.status(); st.State != "connected" || st.Blocked || st.Route != "vpn" {
		r.Fatalf("not connected: %+v", st)
	}
	r.take()
}

func (r *vpnRig) wantState(when, state, route string, blocked bool) vpnStatusDTO {
	r.Helper()
	st := r.status()
	if st.State != state || st.Route != route || st.Blocked != blocked {
		r.Errorf("%s: state %q, route %q, blocked %v (error %q); want %q, %q, %v", when, st.State, st.Route, st.Blocked, st.Error, state, route, blocked)
	}
	if vpn := egressroute.Current().VPN; vpn != (route == "vpn") {
		r.Errorf("%s: the panel is on the VPN: %v", when, vpn)
	}
	return st
}

func TestDecideRoute(t *testing.T) {
	const down, connecting, up, again, failed = vpnapi.StateDisconnected, vpnapi.StateConnecting, vpnapi.StateConnected, vpnapi.StateReconnecting, vpnapi.StateError
	all := []vpnapi.State{down, connecting, up, again, failed, ""}
	for _, c := range []struct {
		active               bool
		killSwitch, lockdown bool
		vpn                  []vpnapi.State
	}{
		{false, false, false, nil},
		{false, true, false, nil},
		{false, false, true, all},
		{false, true, true, all},
		{true, false, false, []vpnapi.State{connecting, up}},
		{true, true, false, all},
		{true, false, true, all},
		{true, true, true, all},
	} {
		for _, st := range all {
			for _, other := range []bool{false, true} { // the other two switches do not matter
				o := pgdb.VPNOptions{KillSwitch: c.killSwitch, Lockdown: c.lockdown, LLM: other, Services: other}
				if got, want := decideRoute(c.active, st, o), slices.Contains(c.vpn, st); got != want {
					t.Errorf("active %v, state %q, %+v: vpn = %v, want %v", c.active, st, o, got, want)
				}
			}
		}
	}
}

func TestConnectBlocksBeforeTunnelIsUp(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.tick()
	r.wantEvents("start", "runner direct")
	r.wantState("start", "disconnected", "direct", false)
	if err := r.s.m.SetGlobalProxy("http://t-vpn.example:1"); err != nil {
		t.Fatal(err)
	}
	id := storeVPN(t, r.s.m.pg, "a")
	r.mu.Lock()
	r.proxy = nil
	r.mu.Unlock()

	st := r.do(200, "POST", r.connectPath(id), "")
	r.wantEvents("connect", "panel vpn, runner vpn one, dials, close, connect a")
	if st.State != "connecting" || !st.Blocked || st.Route != "vpn" || st.Profile == nil || st.Profile.ID != id || st.Profile.Label != "a" || st.Profile.Kind != "wireguard" {
		t.Errorf("answer = %+v", st)
	}
	if got := r.container.connects; len(got) != 1 || got[0].Config != wgTestFile || got[0].Username != vpnTestUser || got[0].Password != vpnTestPass {
		t.Error("the container did not get the stored profile")
	}
	// Were the proxy cleared first, traffic would go direct for a moment.
	if !slices.Equal(r.proxy, []string{"http://t-vpn.example:1"}) || r.s.m.GlobalProxy() != "" {
		t.Errorf("global proxy at the change = %q, after it %q", r.proxy, r.s.m.GlobalProxy())
	}

	r.container.state(vpnapi.StateConnected)
	r.tick()
	r.wantState("connected", "connected", "vpn", false)
	r.wantEvents("connected", "")

	// Another profile: blocked in between, connections through the old tunnel closed.
	b := storeVPN(t, r.s.m.pg, "b")
	r.do(200, "POST", r.connectPath(b), "")
	r.wantEvents("switch", "dials, close, connect b")
	r.wantState("switch", "connecting", "vpn", true)

	// The runner refuses: the panel stays on the VPN, and no tunnel starts.
	r.do(200, "POST", "/api/vpn/disconnect", "")
	r.wantEvents("disconnect", "disconnect, panel direct, runner direct, dials, close")
	r.runner.fail(errors.New("lookup artex-runner on 127.0.0.11:53: no such host"))
	st = r.do(200, "POST", r.connectPath(id), "")
	r.wantEvents("runner down", "panel vpn, runner vpn one, dials, close")
	// The runner may still be direct, so nothing may say that traffic is blocked.
	if st.Blocked || st.RunnerSynced || st.Route != "vpn" || !strings.Contains(st.Error, "already running") || strings.Contains(st.Error, "127.0.0.11") {
		t.Errorf("runner down = %+v", st)
	}
	r.runner.fail(nil)
	r.tick()
	r.wantEvents("runner back", "runner vpn one")
	r.tick() // the poller does not wait for a retry
	r.wantEvents("runner back, next round", "connect a")
	if st := r.wantState("runner back", "connecting", "vpn", true); st.Error != "" {
		t.Errorf("error = %q", st.Error)
	}
}

func TestConnectRefusedReasons(t *testing.T) {
	empty, short := "", "short-secret"
	for _, c := range []struct {
		name string
		opts vpnRigOpts
		env  [2]string
		prep func(*vpnRig)
		want string
	}{
		{name: "no token", opts: vpnRigOpts{token: &empty}, want: "ARTEX_VPN_TOKEN"},
		{name: "bad token", opts: vpnRigOpts{token: &short}, want: "32 characters"},
		{name: "operator proxy", env: [2]string{sandbox.EnvEgressUpstreamProxy, "http://op.example:1"}, want: "ARTEX_EGRESS_UPSTREAM_PROXY"},
		{name: "kubernetes", env: [2]string{"KUBERNETES_SERVICE_HOST", "10.0.0.1"}, want: "Kubernetes"},
		{name: "unknown sandbox mode", opts: vpnRigOpts{mode: "other"}, want: "ARTEX_SANDBOX"},
		{name: "old runner", prep: func(r *vpnRig) { r.runner.health.VPNSupported = false }, want: "runner"},
		{name: "operator proxy of the runner", prep: func(r *vpnRig) {
			r.runner.health.VPNSupported, r.runner.health.EgressUpstreamProxyConfigured = false, true
		}, want: "ARTEX_EGRESS_UPSTREAM_PROXY"},
		{name: "runner down", prep: func(r *vpnRig) { r.runner.healthEr = errors.New("lookup artex-runner on 127.0.0.11:53") }, want: "runner"},
		{name: "login missing", prep: func(r *vpnRig) {
			if _, err := r.s.m.pg.Exec(`UPDATE vpn_profiles SET needs_login=true, username=''`); err != nil {
				t.Fatal(err)
			}
		}, want: "user name"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.env[0] != "" {
				t.Setenv(c.env[0], c.env[1])
			}
			r := newVPNRig(t, c.opts)
			id := storeVPN(t, r.s.m.pg, "a")
			if c.prep != nil {
				c.prep(r)
			}
			w := r.request("POST", r.connectPath(id), "")
			if w.Code != 409 || !strings.Contains(w.Body.String(), c.want) || strings.Contains(w.Body.String(), "127.0.0.11") || strings.Contains(w.Body.String(), short) {
				t.Errorf("connect: HTTP %d %s, want 409 with %q", w.Code, w.Body, c.want)
			}
			r.wantEvents("a refused connect", "")
			if p, err := r.s.m.pg.ActiveVPNProfile(); p != nil || err != nil {
				t.Errorf("active = %v, %v", p, err)
			}
			if c.name != "login missing" {
				r.tick()
				if st := r.wantState("refused", "disconnected", "direct", false); st.Available || !strings.Contains(st.UnavailableReason, c.want) || (st.UnavailableCode == vpnNoToken) != (c.name == "no token") {
					t.Errorf("available %v: %q (%s)", st.Available, st.UnavailableReason, st.UnavailableCode)
				}
			}
		})
	}
	r := newVPNRig(t, vpnRigOpts{})
	r.do(404, "POST", r.connectPath(1<<40), "")
}

func TestLockdownSurvivesDisconnectAndRestart(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	id := storeVPN(t, r.s.m.pg, "a")
	r.tick()
	r.take()
	st := r.do(200, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	if !st.Options.Lockdown || !st.Options.KillSwitch {
		t.Errorf("options = %+v", st.Options)
	}
	r.wantEvents("lockdown on", "panel blocked, runner vpn one, dials, close")
	r.wantState("lockdown on", "disconnected", "vpn", true)

	r.connected(id)
	r.do(200, "POST", "/api/vpn/disconnect", "")
	r.wantEvents("disconnect", "disconnect, panel blocked, dials, close")
	r.wantState("disconnected", "disconnected", "vpn", true)

	egressroute.Set(egressroute.Route{})
	r.start(vpnRigOpts{})
	if now := egressroute.Current(); !now.VPN || now.Socks != nil {
		t.Errorf("route after a restart = VPN %v, server %v", now.VPN, now.Socks != nil)
	}
	r.tick()
	r.wantState("restarted", "disconnected", "vpn", true)

	r.take()
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":false}`)
	r.wantEvents("lockdown off", "panel direct, runner direct, dials, close")
	r.wantState("lockdown off", "disconnected", "direct", false)
}

func TestLockdownRefusedWithoutSandbox(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{mode: sandbox.ModeOff})
	r.tick()
	r.take()
	if w := r.request("PUT", "/api/vpn/options", `{"lockdown":true,"llm":true}`); w.Code != 409 || !strings.Contains(w.Body.String(), "ARTEX_SANDBOX=required") {
		t.Errorf("HTTP %d %s", w.Code, w.Body)
	}
	if o, err := r.s.m.pg.GetVPNOptions(); err != nil || o != (pgdb.VPNOptions{KillSwitch: true}) {
		t.Errorf("a refused change was stored: %+v, %v", o, err)
	}
	st := r.wantState("refused", "disconnected", "direct", false)
	if st.Enforced || !st.Available {
		t.Errorf("enforced %v, available %v (%s)", st.Enforced, st.Available, st.UnavailableReason)
	}
	// The VPN itself works without the sandbox.
	r.connected(storeVPN(t, r.s.m.pg, "a"))

	required := newVPNRig(t, vpnRigOpts{})
	required.tick()
	if !required.status().Enforced {
		t.Error("not enforced with ARTEX_SANDBOX=required")
	}
	// An old runner ignores the route, so Lockdown would not hold.
	required.runner.health.VPNSupported = false
	required.do(409, "PUT", "/api/vpn/options", `{"lockdown":true}`)
}

func TestRestartIsBlockedUntilConnected(t *testing.T) {
	var id int64
	r := newVPNRig(t, vpnRigOpts{before: func(d *pgdb.DB) {
		id = storeVPN(t, d, "a")
		if _, err := d.ActivateVPNProfile(id); err != nil {
			t.Fatal(err)
		}
	}})
	if now := egressroute.Current(); !now.VPN || now.Socks != nil {
		t.Fatalf("route after New = VPN %v, server %v", now.VPN, now.Socks != nil)
	}
	r.wantState("restarted", "connecting", "vpn", false) // the runner may be direct
	// A command that comes before the poller moves the runner first.
	if route, err := r.c.TaskRoute(t.Context()); err != nil || route.Mode != sandbox.RouteVPN || sandbox.ValidateEgressRoute(*route) != nil {
		t.Errorf("task route = %+v, %v", route, err)
	}
	if got := r.take(); !strings.HasPrefix(got, "runner vpn ") {
		t.Errorf("events = %q", got)
	}
	r.tick()
	r.wantEvents("first round", "panel vpn, runner vpn one, dials, close, connect a")
	r.wantState("first round", "connecting", "vpn", true)
	r.container.state(vpnapi.StateConnected)
	r.tick()
	r.wantState("connected", "connected", "vpn", false)

	// The container kept the tunnel while the panel restarted: nothing to do for it.
	egressroute.Set(egressroute.Route{})
	r.start(vpnRigOpts{})
	r.take()
	r.tick()
	r.wantEvents("second restart", "panel vpn, runner vpn one, dials, close")
	r.wantState("second restart", "connected", "vpn", false)

	// No container at all.
	r.container.fail(errors.New("lookup artex-vpn on 127.0.0.11:53: no such host"))
	egressroute.Set(egressroute.Route{})
	r.start(vpnRigOpts{})
	for range 4 {
		r.tick()
	}
	if st := r.wantState("no container", "error", "vpn", true); st.Error == "" || strings.Contains(st.Error, "127.0.0.11") {
		t.Errorf("error = %q", st.Error)
	}
	if r.runner.route.Mode != sandbox.RouteVPN {
		t.Error("the runner was not blocked")
	}
}

func TestUnreadableVPNStateBlocks(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{before: func(d *pgdb.DB) {
		if err := d.SetSetting("vpn_lockdown", "maybe"); err != nil {
			t.Fatal(err)
		}
	}})
	if now := egressroute.Current(); !now.VPN || now.Socks != nil || !now.LLM || !now.Services {
		t.Errorf("route = VPN %v, server %v, LLM %v, services %v", now.VPN, now.Socks != nil, now.LLM, now.Services)
	}
	r.tick()
	if st := r.wantState("unreadable", "disconnected", "vpn", true); st.Error == "" {
		t.Error("no error")
	}
	if w := r.request("PUT", "/api/settings", `{"global_proxy":"http://t-vpn.example:1"}`); w.Code != 409 {
		t.Errorf("a proxy was activated: HTTP %d %s", w.Code, w.Body)
	}
	if err := r.s.m.pg.SetSetting("vpn_lockdown", "false"); err != nil {
		t.Fatal(err)
	}
	r.tick()
	r.wantState("readable again", "disconnected", "direct", false)
}

func TestNewInstanceReconnects(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	id := storeVPN(t, r.s.m.pg, "a")
	r.connected(id)
	r.container.set(func(st *vpnapi.Status) { *st = vpnapi.Status{Instance: "two", State: vpnapi.StateDisconnected} })
	r.tick()
	r.wantEvents("new container", "runner vpn two, dials, close, connect a")
	r.wantState("new container", "connecting", "vpn", true)
	r.container.state(vpnapi.StateConnected)
	r.tick()
	r.wantState("connected again", "connected", "vpn", false)
	r.wantEvents("connected again", "")
}

func TestVPNFailedPolls(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.connected(storeVPN(t, r.s.m.pg, "a"))
	down := errors.New("connection refused")
	for _, killSwitch := range []bool{true, false} {
		r.do(200, "PUT", "/api/vpn/options", fmt.Sprintf(`{"kill_switch":%v}`, killSwitch))
		r.take()
		r.container.fail(down)
		r.tick()
		r.tick()
		r.wantState("two failed polls", "connected", "vpn", false)
		r.wantEvents("two failed polls", "")
		r.tick()
		if killSwitch {
			r.wantState("three failed polls", "error", "vpn", true)
			r.wantEvents("three failed polls", "panel blocked, dials, close")
		} else {
			r.wantState("three failed polls, switch off", "error", "direct", false)
			r.wantEvents("three failed polls, switch off", "panel direct, runner direct, dials, close")
		}
		r.container.fail(nil)
		r.tick()
		r.wantState("back", "connected", "vpn", false)
	}
}

func TestVPNConnectWithoutContainer(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.container.fail(errors.New("connection refused"))
	for range 4 {
		r.tick()
	}
	r.take()
	id := storeVPN(t, r.s.m.pg, "a")
	r.do(200, "POST", r.connectPath(id), "")
	r.wantEvents("connect", "panel blocked, runner vpn unknown, dials, close, connect a")
	r.tick()
	r.tick()
	r.wantEvents("still no answer", "")
	r.wantState("still no answer", "error", "vpn", true)
	r.container.fail(nil)
	r.tick()
	r.wantEvents("container back", "panel vpn, runner vpn one, dials, close, connect a")
	r.wantState("container back", "connecting", "vpn", true)
}

func TestVPNDropWithoutKillSwitch(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	id := storeVPN(t, r.s.m.pg, "a")
	r.connected(id)
	r.container.state(vpnapi.StateReconnecting)
	r.tick()
	r.wantState("dropped", "reconnecting", "vpn", true)
	r.wantEvents("dropped", "")
	r.do(200, "PUT", "/api/vpn/options", `{"kill_switch":false}`)
	r.wantEvents("kill switch off", "panel direct, runner direct, dials, close")
	r.wantState("kill switch off", "reconnecting", "direct", false)
	r.container.state(vpnapi.StateConnected)
	r.tick()
	r.wantEvents("up again", "panel vpn, runner vpn one, dials, close")

	// A profile the container refuses is not sent again and again.
	r.container.connectErr = &vpnapi.AnswerError{Status: 400, Text: "The VPN file is not valid."}
	st := r.do(200, "POST", r.connectPath(id), "")
	if st.State != "error" || st.Route != "direct" || st.Error != "The VPN file is not valid." {
		t.Errorf("refused = %+v", st)
	}
	r.container.set(func(st *vpnapi.Status) { st.State, st.ProfileID = vpnapi.StateDisconnected, 0 })
	r.take()
	r.tick()
	r.wantEvents("after a refusal", "")
}

func TestVPNGivesWayToAProxy(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	id := storeVPN(t, d, "a")
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", "http://t-vpn.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	pool := fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID)
	for name, c := range map[string]struct{ method, path, body string }{
		"pool":     {"POST", pool, ""},
		"settings": {"PUT", "/api/settings", `{"global_proxy":"http://t-vpn-manual.example:1"}`},
	} {
		r.connected(id)
		r.do(200, "PUT", "/api/vpn/options", `{"lockdown":true}`)
		if w := r.request(c.method, c.path, c.body); w.Code != 409 || !strings.Contains(w.Body.String(), "Lockdown") {
			t.Errorf("%s under Lockdown: HTTP %d %s", name, w.Code, w.Body)
		}
		if p, err := d.ActiveVPNProfile(); p == nil || err != nil || r.s.m.GlobalProxy() != "" {
			t.Errorf("%s: a refused proxy changed something (%v)", name, err)
		}
		r.do(200, "PUT", "/api/vpn/options", `{"lockdown":false}`)
		r.do(200, "PUT", "/api/settings", `{"global_proxy":""}`)
		r.wantState(name+": no proxy given", "connected", "vpn", false)

		r.take()
		r.do(200, c.method, c.path, c.body)
		r.wantEvents(name, "disconnect, panel direct, runner direct, dials, close")
		if st := r.wantState(name, "disconnected", "proxy", false); st.Profile != nil {
			t.Errorf("%s: profile = %+v", name, st.Profile)
		}
	}
}

// The answer to the COMMIT that replaces the VPN by a proxy gets lost. Traffic may
// then go through the proxy, or nowhere, but never directly.
func TestVPNUnclearProxyCommit(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	t.Cleanup(func() { proxyStoredHook = nil })
	id := storeVPN(t, d, "a")
	const pool, manual = "http://t-vpn.example:3128", "http://t-vpn-manual.example:1"
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", pool, true)
	if err != nil {
		t.Fatal(err)
	}
	// What traffic would use, whenever the panel route or the agents change.
	setRoute, rebuild, syncProxy := r.c.setRoute, r.c.rebuild, r.c.syncProxy
	r.c.setRoute = func(route egressroute.Route) {
		if !route.VPN && r.s.m.GlobalProxy() == "" {
			t.Error("the panel went direct")
		}
		setRoute(route)
	}
	r.c.rebuild = func() error {
		if r.s.m.GlobalProxy() != "" {
			r.event("agents")
		}
		return rebuild()
	}
	for name, c := range map[string]struct{ method, path, body, proxy string }{
		"pool":     {"POST", fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID), "", pool},
		"settings": {"PUT", "/api/settings", `{"global_proxy":"` + manual + `"}`, manual},
	} {
		for _, broken := range []string{"", "load", "value"} {
			t.Run(strings.TrimSpace(name+" "+broken), func(t *testing.T) {
				r.connected(id)
				proxyStoredHook = func() error {
					if broken == "value" {
						if err := d.SetSetting(settingGlobalProxy, "ftp://user:"+vpnTestPass+"@x"); err != nil {
							t.Error(err)
						}
					}
					return errLostAnswer
				}
				if broken == "load" {
					r.c.syncProxy = func() (bool, error) { return false, errLostAnswer }
				}
				r.do(500, c.method, c.path, c.body)
				proxyStoredHook = nil
				if broken != "" {
					want := errVPNUnreadable
					if broken == "value" {
						want = errVPNProxy
					}
					if st := r.wantState("proxy not loaded", "disconnected", "vpn", true); st.Error != string(want) {
						t.Errorf("error = %q", st.Error)
					}
					if w := r.request("PUT", "/api/settings", `{"global_proxy":"http://t-vpn-new.example:1"}`); w.Code != 409 || !strings.Contains(w.Body.String(), string(want)) {
						t.Errorf("a new proxy: HTTP %d %s", w.Code, w.Body)
					}
					r.wantEvents("proxy not loaded", "disconnect, panel blocked, dials, close")
					r.tick()
					r.wantState("still not loaded", "disconnected", "vpn", true)
					if r.runner.route.Mode != sandbox.RouteVPN {
						t.Error("the runner is direct")
					}
					r.take()
					r.c.syncProxy = syncProxy
					if err := d.SetSetting(settingGlobalProxy, c.proxy); err != nil {
						t.Fatal(err)
					}
					r.tick()
					r.wantEvents("loaded by the poller", "agents, panel direct, runner direct, dials, close")
				} else {
					r.wantEvents("proxy loaded", "disconnect, agents, panel direct, runner direct, dials, close")
				}
				if st := r.wantState("proxy", "disconnected", "proxy", false); st.Profile != nil || r.s.m.GlobalProxy() != c.proxy {
					t.Errorf("proxy %q, status %+v", r.s.m.GlobalProxy(), st)
				}
			})
		}
	}
	// Without a VPN too, memory follows the database.
	proxyStoredHook = func() error { return errLostAnswer }
	r.do(500, "POST", fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID), "")
	if got := r.s.m.GlobalProxy(); got != pool {
		t.Errorf("without a VPN: proxy %q", got)
	}
	r.do(500, "PUT", "/api/settings", `{"global_proxy":"`+manual+`"}`)
	if got := r.s.m.GlobalProxy(); got != manual {
		t.Errorf("without a VPN: proxy %q", got)
	}
	proxyStoredHook = nil

	// A label edit does not wait for a change of the route.
	r.c.own.Lock()
	edited := make(chan struct{})
	go func() {
		defer close(edited)
		r.do(200, "PATCH", fmt.Sprintf("/api/proxy-pool/%d", e.ID), `{"label":"t-vpn-renamed"}`)
	}()
	select {
	case <-edited:
	case <-time.After(5 * time.Second):
		t.Error("a label edit waits for the route")
	}
	r.c.own.Unlock()
	<-edited
}

// An agent that still has the empty proxy of the VPN would go direct.
func TestVPNFailedRebuildBlocks(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	id := storeVPN(t, d, "a")
	const pool = "http://t-vpn.example:3128"
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", pool, true)
	if err != nil {
		t.Fatal(err)
	}
	r.connected(id)
	failing := true
	r.c.rebuild = func() error {
		if failing {
			return errors.New("active profile changed during reload")
		}
		r.event("agents")
		return nil
	}
	r.do(200, "POST", fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID), "")
	r.wantEvents("not rebuilt", "disconnect, panel blocked, dials, close")
	if st := r.wantState("not rebuilt", "disconnected", "vpn", true); st.Error != string(errVPNAgents) {
		t.Errorf("error = %q", st.Error)
	}
	r.tick()
	if r.wantState("still not rebuilt", "disconnected", "vpn", true); r.runner.route.Mode != sandbox.RouteVPN {
		t.Error("the runner is direct")
	}
	r.take()
	failing = false
	r.tick()
	r.wantEvents("rebuilt", "agents, panel direct, runner direct, dials, close")
	if st := r.wantState("rebuilt", "disconnected", "proxy", false); st.Error != "" || r.s.m.GlobalProxy() != pool {
		t.Errorf("proxy %q, error %q", r.s.m.GlobalProxy(), st.Error)
	}
	r.tick()
	r.wantEvents("once", "")
}

// errVPNAgents names the way out of a rebuild that goes on failing: the retry has
// the settings in memory, which can differ from the stored ones.
func TestVPNLastingRebuildFailureEnds(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	profile := pgdb.LLMProfile{Name: "t-vpn-llm", Format: "openai", Model: "a", BaseURL: "http://llm.example/v1", APIKey: "k"}
	id, err := d.SaveProfile(&profile)
	if err != nil {
		t.Fatal(err)
	}
	profile.Name = "t-vpn-llm2"
	other, err := d.SaveProfile(&profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_profiles WHERE name LIKE 't-vpn-llm%'`) })
	activate := func(id int64) {
		t.Helper()
		if w := r.request("POST", "/api/llm/profiles/active", fmt.Sprintf(`{"id":%d}`, id)); !strings.Contains(w.Body.String(), "applied") {
			t.Fatalf("HTTP %d %s", w.Code, w.Body)
		}
	}
	activate(id)
	vpnID := storeVPN(t, d, "a")
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", "http://t-vpn.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	r.connected(vpnID)
	if _, err := d.Exec(`UPDATE llm_profiles SET model='b' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	r.do(200, "POST", fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID), "")
	for range 3 {
		r.tick()
	}
	if st := r.wantState("still failing", "disconnected", "vpn", true); st.Error != string(errVPNAgents) {
		t.Errorf("error = %q", st.Error)
	}
	// Saving is no way out: the name of the endpoint cannot be looked up now.
	if w := r.request("POST", "/api/llm/profiles", fmt.Sprintf(`{"id":%d,"name":"t-vpn-llm","format":"openai","model":"b","base_url":"http://llm.example/v1"}`, id)); w.Code != 400 {
		t.Errorf("save: HTTP %d %s", w.Code, w.Body)
	}
	activate(other)
	r.tick()
	r.wantState("another profile is active", "disconnected", "proxy", false)
}

// Without a global LLM nothing is rebuilt. Tasks and chats with a profile of their
// own have agents all the same.
func TestVPNSkippedRebuildDropsAgents(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	r.connected(storeVPN(t, d, "a"))
	e, err := d.CreateProxyPoolEntry("t-vpn-pool", "http://t-vpn.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	r.s.llmOn = false
	r.s.taskAgents["7"] = &taskAgentBundle{}
	r.s.profChatAgents[7] = &agent.ChatAgent{}
	setRoute, opened := r.c.setRoute, false
	r.c.setRoute = func(route egressroute.Route) {
		if !route.VPN {
			opened = true
			if r.s.taskAgents["7"] != nil || r.s.profChatAgents[7] != nil {
				t.Error("the route opened with agents of the old proxy")
			}
		}
		setRoute(route)
	}
	r.do(200, "POST", fmt.Sprintf("/api/proxy-pool/%d/activate", e.ID), "")
	if r.wantState("proxy", "disconnected", "proxy", false); !opened {
		t.Error("the route did not change")
	}
}

// An older version can store a proxy while a profile is active.
func TestVPNDisconnectAppliesAStoredProxy(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	r.connected(storeVPN(t, d, "a"))
	const stored = "http://t-vpn.example:3128"
	if err := d.SetSetting(settingGlobalProxy, stored); err != nil {
		t.Fatal(err)
	}
	r.proxy = nil
	r.do(200, "POST", "/api/vpn/disconnect", "")
	r.wantEvents("disconnect", "disconnect, panel direct, runner direct, dials, close")
	r.wantState("disconnect", "disconnected", "proxy", false)
	if len(r.proxy) != 1 || r.proxy[0] != stored {
		t.Errorf("proxy when the panel went direct: %q", r.proxy)
	}
}

// A run in progress keeps its tools.
func TestVPNRunningToolsFollowTheProxy(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{mode: sandbox.ModeOff})
	d := r.s.m.pg
	var direct, proxied atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct.Add(1) }))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { proxied.Add(1) }))
	defer proxy.Close()
	r.connected(storeVPN(t, d, "a"))
	tool := agent.NewWebFetchTool(context.Background(), r.s.m.ProxyAddr(), r.s.m.ProxyCACert())
	search := r.s.m.WebSearchOpts()
	r.do(200, "PUT", "/api/settings", `{"global_proxy":"`+proxy.URL+`","web_search_proxy":"`+proxy.URL+`"}`)
	t.Cleanup(func() { _ = d.SetSetting(settingWebSearchProxy, "") })
	r.wantState("proxy", "disconnected", "proxy", false)
	if _, err := tool.Call(context.Background(), json.RawMessage(`{"url":"`+target.URL+`"}`), nil); err != nil {
		t.Fatal(err)
	}
	if direct.Load() != 0 || proxied.Load() != 1 {
		t.Errorf("%d requests left directly, %d at the proxy", direct.Load(), proxied.Load())
	}
	if search.ProxyNow == nil || search.ProxyNow() != proxy.URL {
		t.Error("web search does not know the new proxy")
	}
}

// Lockdown can be turned on while a proxy is stored. The settings page then sends
// that proxy along with every other change.
func TestVPNLockdownKeepsAStoredProxy(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	const settings = `{"global_proxy":"http://t-vpn.example:1"}`
	r.do(200, "PUT", "/api/settings", settings)
	r.wantState("proxy", "disconnected", "proxy", false)
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	r.do(200, "PUT", "/api/settings", settings)
	r.wantState("lockdown", "disconnected", "vpn", true)
	r.do(409, "PUT", "/api/settings", `{"global_proxy":"http://t-vpn.example:2"}`)
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":false}`)
	r.wantState("lockdown off", "disconnected", "proxy", false)
}

// A new address of the active pool entry is a new global proxy.
func TestVPNLockdownRefusesAPoolEdit(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	const address = "http://t-vpn.example:3128"
	active, err := d.CreateProxyPoolEntry("t-vpn-active", address, true)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.CreateProxyPoolEntry("t-vpn-other", "http://t-vpn.example:3129", true)
	if err != nil {
		t.Fatal(err)
	}
	path := func(e pgdb.ProxyPoolEntry) string { return fmt.Sprintf("/api/proxy-pool/%d", e.ID) }
	r.do(200, "POST", path(active)+"/activate", "")
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	r.do(409, "PATCH", path(active), `{"label":"t-vpn-x","address":"http://t-vpn.example:1"}`)
	if e, err := d.GetProxyPoolEntry(active.ID); err != nil || e.Address != address || e.Label != "t-vpn-active" || r.s.m.GlobalProxy() != address {
		t.Errorf("a refused edit changed something: %q, %v", e.Label, err)
	}
	r.do(200, "PATCH", path(active), `{"label":"t-vpn-renamed","address":"`+address+`"}`)
	r.do(200, "PATCH", path(other), `{"address":"http://t-vpn.example:2"}`)
	r.do(404, "PATCH", "/api/proxy-pool/1099511627776", `{"address":"http://t-vpn.example:2"}`)
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":false}`)
	r.do(200, "PATCH", path(active), `{"address":"http://t-vpn.example:1"}`)
	if got := r.s.m.GlobalProxy(); got != "http://t-vpn.example:1" {
		t.Errorf("global proxy = %q", got)
	}
}

func TestVPNDisconnect(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	id := storeVPN(t, r.s.m.pg, "a")
	r.connected(id)
	path := fmt.Sprintf("/api/vpn/profiles/%d", id)
	r.do(409, "DELETE", path, "")
	r.do(409, "PATCH", path, `{"dns":"9.9.9.9"}`)
	r.do(200, "PATCH", path, `{"label":"renamed"}`)
	if st := r.status(); st.Profile == nil || st.Profile.Label != "renamed" {
		t.Errorf("profile = %+v", st.Profile)
	}
	// The container does not answer. The user still gets out, and the tunnel is
	// stopped once it does.
	r.container.fail(errors.New("connection refused"))
	r.do(200, "POST", "/api/vpn/disconnect", "")
	r.wantState("disconnected", "disconnected", "direct", false)
	r.container.fail(nil)
	r.take()
	r.tick()
	r.wantEvents("container back", "disconnect")
	r.tick()
	r.wantEvents("nothing left", "")
	r.do(200, "DELETE", path, "")
}

func TestVPNRemovedToken(t *testing.T) {
	empty := ""
	var id int64
	r := newVPNRig(t, vpnRigOpts{token: &empty, before: func(d *pgdb.DB) {
		id = storeVPN(t, d, "a")
		if _, err := d.ActivateVPNProfile(id); err != nil {
			t.Fatal(err)
		}
		if err := d.SaveVPNOptions(pgdb.VPNOptions{KillSwitch: true, Lockdown: true}); err != nil {
			t.Fatal(err)
		}
	}})
	st := r.wantState("no token", "disconnected", "direct", false)
	if st.Available || !strings.Contains(st.UnavailableReason, "ARTEX_VPN_TOKEN") || !strings.Contains(st.UnavailableReason, "direct") {
		t.Errorf("available %v: %q", st.Available, st.UnavailableReason)
	}
	r.c.start(t.Context()) // no poller
	r.c.wg.Wait()
	if ex := agent.CurrentSandboxExecutor(); ex == nil || ex.Routes != nil {
		t.Error("runner requests carry a route")
	}
	// A proxy works as before, and the stored state can be left.
	r.do(200, "PUT", "/api/settings", `{"global_proxy":"http://t-vpn.example:1"}`)
	r.do(200, "PUT", "/api/vpn/options", `{"lockdown":false}`)
	r.do(409, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	r.do(200, "POST", "/api/vpn/disconnect", "")
	if st := r.status(); strings.Contains(st.UnavailableReason, "direct") || st.Route != "proxy" {
		t.Errorf("after leaving: %+v", st)
	}
	r.wantEvents("without a token", "")
}

func TestVPNInvalidToken(t *testing.T) {
	short := "short-secret"
	r := newVPNRig(t, vpnRigOpts{token: &short})
	r.tick()
	r.wantState("nothing active", "disconnected", "direct", false)
	if route, err := r.c.TaskRoute(t.Context()); err != nil || route.Mode != sandbox.RouteDirect {
		t.Errorf("task route = %v, %v", route, err)
	}
	id := storeVPN(t, r.s.m.pg, "a")
	if _, err := r.s.m.pg.ActivateVPNProfile(id); err != nil {
		t.Fatal(err)
	}
	egressroute.Set(egressroute.Route{})
	r.start(vpnRigOpts{})
	r.tick()
	if st := r.wantState("active profile", "error", "vpn", true); !strings.Contains(st.Error, "32 characters") {
		t.Errorf("error = %q", st.Error)
	}
	r.do(200, "POST", "/api/vpn/disconnect", "")
	r.wantState("left", "disconnected", "direct", false)
}

func TestVPNExitIP(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	answer := "203.0.113.9\n"
	var asked atomic.Int32
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		fmt.Fprint(w, answer)
	}))
	defer echo.Close()
	routetest.LocalDNS(t)
	if err := r.s.m.pg.SetSetting(settingProxyCheckURL, "http://echo.example/ip"); err != nil {
		t.Fatal(err)
	}
	r.socks.Open("echo.example:80", strings.TrimPrefix(echo.URL, "http://"))
	id := storeVPN(t, r.s.m.pg, "a")
	r.connected(id)
	if st := r.status(); st.ExitIP != "203.0.113.9" || asked.Load() != 1 {
		t.Errorf("exit IP = %q after %d questions", st.ExitIP, asked.Load())
	}
	if got := r.socks.Targets(); !slices.Equal(got, []string{"echo.example:80"}) {
		t.Errorf("the VPN was asked for %q", got)
	}
	for range 3 {
		r.tick() // a minute each
	}
	if asked.Load() != 1 {
		t.Errorf("asked %d times within 5 minutes", asked.Load())
	}
	answer = strings.Repeat("<script>", 100)
	r.tick()
	r.tick()
	if st := r.status(); asked.Load() != 2 || st.ExitIP != "" {
		t.Errorf("asked %d times, exit IP = %q", asked.Load(), st.ExitIP)
	}
	answer = "203.0.113.10"
	r.tick()
	if st := r.status(); st.ExitIP != "203.0.113.10" {
		t.Errorf("exit IP = %q", st.ExitIP)
	}
	r.container.state(vpnapi.StateReconnecting)
	r.tick()
	if st := r.status(); st.ExitIP != "" {
		t.Errorf("exit IP while reconnecting = %q", st.ExitIP)
	}
}

// From the moment the route changes until the runner has confirmed it, commands that
// already run may still be on the old one.
func TestVPNStatusDuringARunnerChange(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.tick()
	if st := r.wantState("direct", "disconnected", "direct", false); !st.RunnerSynced || st.Error != "" {
		t.Errorf("direct = %+v", st)
	}
	during := func(want bool) (seen *vpnStatusDTO) {
		seen = new(vpnStatusDTO)
		r.runner.during = func() {
			*seen = r.status()
			if seen.Blocked != want || seen.RunnerSynced || !strings.Contains(seen.Error, "already running") {
				t.Errorf("during the change = %+v", seen)
			}
		}
		return seen
	}
	seen := during(false)
	st := r.do(200, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	if seen.Route != "vpn" || !st.Blocked || !st.RunnerSynced || st.Error != "" {
		t.Errorf("during %+v, confirmed %+v", seen, st)
	}
	// From one VPN route to the next nothing can be direct.
	during(true)
	r.container.set(func(st *vpnapi.Status) { st.Instance = "two" })
	r.tick()
	if st := r.wantState("new container", "disconnected", "vpn", true); !st.RunnerSynced {
		t.Error("not confirmed")
	}

	off := newVPNRig(t, vpnRigOpts{mode: sandbox.ModeOff})
	if st := off.do(200, "POST", off.connectPath(storeVPN(t, off.s.m.pg, "a")), ""); !st.RunnerSynced || !st.Blocked {
		t.Errorf("without a runner = %+v", st)
	}
}

// A runner that hangs or fails slowly must hold up neither the owner of the route
// once per waiting command, nor the poller.
func TestVPNSlowFailingRunner(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	id := storeVPN(t, r.s.m.pg, "a")
	r.connected(id)
	const slow = 300 * time.Millisecond
	var calls atomic.Int32
	r.runner.during = func() { calls.Add(1); time.Sleep(slow) }
	r.runner.fail(errors.New("no answer"))
	r.c.edit(func(s *vpnState) { s.synced = false })
	var wg sync.WaitGroup
	start := time.Now()
	for range 10 {
		wg.Go(func() {
			if _, err := r.c.TaskRoute(t.Context()); err == nil {
				t.Error("a command got a route the runner has not confirmed")
			}
		})
	}
	time.Sleep(slow / 3)
	r.do(200, "POST", r.connectPath(id), "")
	if took := time.Since(start); took > 4*slow || calls.Load() > 3 {
		t.Errorf("connect took %v, the runner was called %d times", took, calls.Load())
	}
	wg.Wait()
	calls.Store(0)
	for range 5 { // within the pause after a failure
		_, _ = r.c.TaskRoute(t.Context())
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("%d calls right after a failure", n)
	}

	// The poller goes on while its retry hangs, and nobody waits for it.
	release, hanging := make(chan struct{}), make(chan struct{})
	var once sync.Once
	r.runner.during = func() { once.Do(func() { close(hanging) }); <-release }
	r.container.set(func(st *vpnapi.Status) { st.Log = []vpnapi.LogLine{{Text: "seen by the poll"}} })
	r.mu.Lock()
	r.now = r.now.Add(time.Minute)
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); r.c.tick(t.Context()) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the poller waits for its retry")
	}
	<-hanging
	if st := r.wantState("retry hangs", "connecting", "vpn", true); len(st.Log) != 1 || st.RunnerSynced {
		t.Errorf("retry hangs = %+v", st)
	}
	close(release)
	<-done
	r.idle()
}

// The caller of a command goes away. That is no fault of the runner.
func TestVPNCancelledResync(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.tick()
	ctx, cancel := context.WithCancel(t.Context())
	r.runner.during = cancel
	_ = r.c.Resync(ctx)
	r.idle()
	r.runner.during = nil
	r.tick()
	if st := r.status(); st.Error != "" || !st.RunnerSynced {
		t.Errorf("after a cancelled command = %+v", st)
	}
}

// unclearStore stores and then reports a failure, as when the answer to a COMMIT is
// lost.
type unclearStore struct{ vpnStore }

var errLostAnswer = errors.New("connection reset by peer")

func (s unclearStore) ActivateVPNProfile(id int64) (pgdb.VPNProfile, error) {
	_, err := s.vpnStore.ActivateVPNProfile(id)
	return pgdb.VPNProfile{}, errors.Join(errLostAnswer, err)
}

func (s unclearStore) DeactivateVPNProfiles() error {
	return errors.Join(errLostAnswer, s.vpnStore.DeactivateVPNProfiles())
}

func (s unclearStore) SaveVPNOptions(o pgdb.VPNOptions) error {
	return errors.Join(errLostAnswer, s.vpnStore.SaveVPNOptions(o))
}

func TestVPNUnclearCommit(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.tick()
	if err := r.s.m.SetGlobalProxy("http://t-vpn.example:1"); err != nil {
		t.Fatal(err)
	}
	id := storeVPN(t, r.s.m.pg, "a")
	r.c.pg = unclearStore{r.c.pg}
	r.do(500, "POST", r.connectPath(id), "")
	if st := r.wantState("connect", "connecting", "vpn", true); st.Profile == nil || st.Profile.ID != id || r.s.m.GlobalProxy() != "" {
		t.Errorf("connect: %+v, proxy %q", st, r.s.m.GlobalProxy())
	}
	r.take()
	r.do(500, "POST", r.connectPath(storeVPN(t, r.s.m.pg, "b")), "")
	r.wantEvents("another profile", "dials, close")
	r.do(500, "PUT", "/api/vpn/options", `{"lockdown":true}`)
	if st := r.status(); !st.Options.Lockdown {
		t.Errorf("options = %+v", st.Options)
	}
	r.do(500, "PUT", "/api/vpn/options", `{"lockdown":false}`)
	r.do(500, "POST", "/api/vpn/disconnect", "")
	if st := r.wantState("disconnect", "disconnected", "direct", false); st.Profile != nil {
		t.Errorf("disconnect = %+v", st)
	}
}

func TestVPNSamples(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.connected(storeVPN(t, r.s.m.pg, "a"))
	r.container.set(func(st *vpnapi.Status) {
		st.RxBytes, st.TxBytes, st.Server = 6000, 60, "192.0.2.10:51820"
		st.TunnelIPs = []netip.Addr{netip.MustParseAddr("10.2.0.2")}
	})
	r.tick()
	st := r.status()
	last := st.Samples[len(st.Samples)-1]
	if last.Rx != 800 || last.Tx != 8 || last.T != r.now.UnixMilli() { // bits per second, over one minute
		t.Errorf("sample = %+v", last)
	}
	if st.RxBytes != 6000 || st.TxBytes != 60 || st.Server != "192.0.2.10:51820" || !slices.Equal(st.TunnelIPs, []string{"10.2.0.2"}) || st.Since == nil {
		t.Errorf("status = %+v", st)
	}
	if newer := r.do(200, "GET", fmt.Sprintf("/api/vpn/status?since=%d", last.T-1), ""); len(newer.Samples) != 1 {
		t.Errorf("%d samples since then, want 1", len(newer.Samples))
	}
	if none := r.do(200, "GET", fmt.Sprintf("/api/vpn/status?since=%d", last.T), ""); none.Samples == nil || len(none.Samples) != 0 {
		t.Errorf("samples = %v, want []", none.Samples)
	}
	r.do(400, "GET", "/api/vpn/status?since=x", "")
	r.container.set(func(st *vpnapi.Status) { st.RxBytes, st.TxBytes = 1, 1 }) // counters of a new tunnel
	r.tick()
	if s := r.status().Samples; s[len(s)-1].Rx != 0 {
		t.Errorf("sample after a reset = %+v", s[len(s)-1])
	}
	for range 700 {
		r.tick()
	}
	if n := len(r.status().Samples); n != 600 {
		t.Errorf("%d samples kept", n)
	}
}

func TestVPNRunnerRestart(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	r.tick()
	r.take()
	route, err := r.c.TaskRoute(t.Context())
	if err != nil || route.Mode != sandbox.RouteDirect {
		t.Fatalf("task route = %v, %v", route, err)
	}
	r.wantEvents("runner in step", "")
	if err := r.c.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.wantEvents("resync", "runner direct")

	// The route changes while an old one is on its way: the new one comes last.
	id := storeVPN(t, r.s.m.pg, "a")
	started, changed := make(chan struct{}), make(chan struct{})
	r.runner.during = sync.OnceFunc(func() {
		close(started)
		for !egressroute.Current().VPN {
			time.Sleep(time.Millisecond)
		}
	})
	go func() {
		defer close(changed)
		<-started
		r.do(200, "POST", r.connectPath(id), "")
	}()
	if err := r.c.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-changed
	if r.runner.route.Mode != sandbox.RouteVPN {
		t.Errorf("the runner ended on %+v", r.runner.route)
	}

	// An old runner takes over: it ignores the route of a request, so none is sent.
	r.runner.health.VPNSupported = false
	r.runner.fail(sandbox.ErrNotFound)
	r.tick()
	if _, err := r.c.TaskRoute(t.Context()); !errors.Is(err, sandbox.ErrEgressRoute) {
		t.Errorf("err = %v, want ErrEgressRoute", err)
	}
	// On the direct route it needs nothing.
	r.do(200, "POST", "/api/vpn/disconnect", "")
	if route, err := r.c.TaskRoute(t.Context()); err != nil || route.Mode != sandbox.RouteDirect || r.status().Error != "" {
		t.Errorf("task route = %v, %v; error %q", route, err, r.status().Error)
	}
}

// Two browser tabs, the poller and running commands at the same time.
func TestVPNOverlap(t *testing.T) {
	r := newVPNRig(t, vpnRigOpts{})
	d := r.s.m.pg
	a, b := storeVPN(t, d, "a"), storeVPN(t, d, "b")
	r.tick()
	var wg sync.WaitGroup
	var poller sync.Mutex
	for worker := range 6 {
		wg.Go(func() {
			rnd := rand.New(rand.NewPCG(1, uint64(worker)))
			for range 25 {
				switch rnd.IntN(9) {
				case 0:
					r.request("POST", r.connectPath(a), "")
				case 1:
					r.request("POST", r.connectPath(b), "")
				case 2:
					r.request("POST", "/api/vpn/disconnect", "")
				case 3:
					r.request("PUT", "/api/vpn/options", fmt.Sprintf(`{"lockdown":%v,"kill_switch":%v}`, rnd.IntN(2) == 0, rnd.IntN(2) == 0))
				case 4:
					r.container.state([]vpnapi.State{vpnapi.StateConnected, vpnapi.StateReconnecting, vpnapi.StateError}[rnd.IntN(3)])
				case 5:
					r.container.set(func(st *vpnapi.Status) {
						*st = vpnapi.Status{Instance: fmt.Sprint("i", rnd.IntN(100)), State: vpnapi.StateDisconnected}
					})
				case 6:
					_, _ = r.c.TaskRoute(t.Context())
					_ = r.c.Resync(t.Context())
				case 7:
					r.request("GET", "/api/vpn/status", "")
					r.request("PATCH", fmt.Sprintf("/api/vpn/profiles/%d", a), `{"dns":"9.9.9.9"}`)
				default:
					poller.Lock() // there is only one
					r.c.tick(t.Context())
					poller.Unlock()
				}
			}
		})
	}
	wg.Wait()
	r.tick()
	r.tick()

	st := r.status()
	p, err := d.ActiveVPNProfile()
	if err != nil || (p == nil) != (st.Profile == nil) || p != nil && p.ID != st.Profile.ID {
		t.Errorf("the database has %+v active (%v), the status %+v", p, err, st.Profile)
	}
	o, err := d.GetVPNOptions()
	if err != nil || o.Lockdown != st.Options.Lockdown || o.KillSwitch != st.Options.KillSwitch {
		t.Errorf("options in the database %+v (%v), in the status %+v", o, err, st.Options)
	}
	vpn := decideRoute(p != nil, vpnapi.State(st.State), o)
	if egressroute.Current().VPN != vpn || (r.runner.route.Mode == sandbox.RouteVPN) != vpn || (st.Route == "vpn") != vpn {
		t.Errorf("want vpn %v: panel %v, runner %+v, status %+v", vpn, egressroute.Current().VPN, r.runner.route, st)
	}
	if vpn && r.runner.route.Instance != r.container.st.Instance {
		t.Errorf("the runner is on %+v, the container is %q", r.runner.route, r.container.st.Instance)
	}
	if want := r.container.st.ProfileID; p == nil && want != 0 || p != nil && want != p.ID {
		t.Errorf("the container runs profile %d, active is %+v", want, p)
	}
}

// The binary starts itself again without the token in its environment, gets it back
// through a pipe, reads it, and removes it (SealProcessEnv, ScrubSecretEnv). This
// runs in a process of its own, because the start counts.
func TestVPNTokenSurvivesTheScrub(t *testing.T) {
	if !slices.Contains(secretEnv, vpnapi.EnvToken) {
		t.Errorf("%s is not in secretEnv", vpnapi.EnvToken)
	}
	if os.Getenv("ARTEX_TEST_VPN_SCRUB") == "" {
		skipWithoutDSN(t)
		cmd := exec.Command(os.Args[0], "-test.run=^TestVPNTokenSurvivesTheScrub$", "-test.v")
		cmd.Env = append(os.Environ(), "ARTEX_TEST_VPN_SCRUB=1", vpnapi.EnvToken+"="+routetest.Token)
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "scrubbed and working") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	SealProcessEnv() // on Linux, everything from here on runs in the second image
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rig := &vpnRig{T: t}
	runner := &fakeVPNRunner{rig: rig, stubSandboxClient: &stubSandboxClient{health: sandbox.HealthResponse{VPNSupported: true}}}
	New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir(), WithSecretScrub(), WithSandbox(runner, sandbox.ModeRequired))
	if _, ok := os.LookupEnv(vpnapi.EnvToken); ok {
		t.Error("the token is still in the environment")
	}
	if !egressroute.Enabled() {
		t.Error("Enabled is false after the scrub")
	}
	if password, _ := m.vpn.socks.User.Password(); password != routetest.Token || m.vpn.container == nil || m.vpn.reason != "" {
		t.Error("the controller lost the token")
	}
	if route, err := agent.CurrentSandboxExecutor().Routes.TaskRoute(t.Context()); err != nil || route.Mode != sandbox.RouteDirect {
		t.Errorf("task route = %v, %v", route, err)
	}
	if !t.Failed() {
		fmt.Println("scrubbed and working")
	}
}
