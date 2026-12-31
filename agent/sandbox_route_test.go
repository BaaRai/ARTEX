package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// routeRunner refuses requests for another route than its own, as artex-runner
// does.
type routeRunner struct {
	route sandbox.EgressRoute
	log   []string
}

func (r *routeRunner) admit(kind string, route *sandbox.EgressRoute) error {
	if route == nil {
		r.log = append(r.log, kind+" without a route")
		return nil
	}
	r.log = append(r.log, kind+" "+route.Mode)
	if *route != r.route {
		return fmt.Errorf("%w: other route", sandbox.ErrEgressRoute)
	}
	return nil
}

func (r *routeRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, r.admit("exec", req.Route)
}
func (r *routeRunner) CancelExec(context.Context, string, string) error { return nil }
func (r *routeRunner) EnsureEgressDial(_ context.Context, _ string, req sandbox.EgressDialRequest) (sandbox.EgressDialResponse, error) {
	return sandbox.EgressDialResponse{Addr: "127.0.0.1:1", Token: strings.Repeat("a", 32)}, r.admit("dial", req.Route)
}

type fakeRoutes struct {
	runner  *routeRunner
	current sandbox.EgressRoute
	err     error // of TaskRoute
	syncErr error
	stuck   bool // Resync does not reach the runner although it says so
}

func (f *fakeRoutes) TaskRoute(context.Context) (*sandbox.EgressRoute, error) {
	r := f.current
	return &r, f.err
}

func (f *fakeRoutes) Resync(context.Context) error {
	f.runner.log = append(f.runner.log, "sync "+f.current.Mode)
	if f.syncErr == nil && !f.stuck {
		f.runner.route = f.current
	}
	return f.syncErr
}

func TestVPNRunnerRequestsCarryTheRoute(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	direct := sandbox.EgressRoute{Mode: sandbox.RouteDirect}
	vpn := sandbox.EgressRoute{Mode: sandbox.RouteVPN, Instance: "one"}
	down := fmt.Errorf("%w: down", sandbox.ErrRunnerUnavailable)

	for _, c := range []struct {
		name    string
		on      sandbox.EgressRoute // of the runner
		routes  *fakeRoutes         // nil: no token
		wantErr error
		want    string // %s is exec or dial
		paused  bool
	}{
		{name: "no token", want: "%s without a route"},
		{name: "same route", on: vpn, routes: &fakeRoutes{current: vpn}, want: "%s vpn"},
		{name: "restarted runner", routes: &fakeRoutes{current: direct}, want: "%s direct, sync direct, %s direct"},
		{name: "one retry only", routes: &fakeRoutes{current: direct, stuck: true}, wantErr: sandbox.ErrEgressRoute, want: "%s direct, sync direct, %s direct"},
		{name: "runner gone", routes: &fakeRoutes{current: direct, syncErr: down}, wantErr: sandbox.ErrRunnerUnavailable, want: "%s direct, sync direct", paused: true},
		{name: "runner not on the VPN", on: direct, routes: &fakeRoutes{current: vpn, err: sandbox.ErrEgressRoute}, wantErr: sandbox.ErrEgressRoute, want: ""},
	} {
		for _, kind := range []string{"exec", "dial"} {
			t.Run(c.name+"/"+kind, func(t *testing.T) {
				runner, paused := &routeRunner{route: c.on}, false
				ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner, OnUnavailable: func(string, error) { paused = true }}
				if c.routes != nil {
					routes := *c.routes
					routes.runner = runner
					ex.Routes = &routes
				}
				SetSandboxExecutor(ex)
				info := SandboxRunInfo{TaskID: "7", TaskDir: t.TempDir()}
				ctx := WithSandboxRunInfo(t.Context(), info)
				var err error
				if kind == "exec" {
					_, err = ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
				} else {
					_, err = ex.resolveEgressDial(ctx, info, false)
				}
				if !errors.Is(err, c.wantErr) || (err == nil) != (c.wantErr == nil) {
					t.Errorf("err = %v, want %v", err, c.wantErr)
				}
				if got, want := strings.Join(runner.log, ", "), strings.ReplaceAll(c.want, "%s", kind); got != want {
					t.Errorf("the runner saw %q, want %q", got, want)
				}
				if paused != c.paused {
					t.Errorf("task paused = %v", paused)
				}
			})
		}
	}
}

// The address of an egress proxy that the change of the route removed must not be
// used again.
func TestVPNResetEgressDial(t *testing.T) {
	runner := &routeRunner{}
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner}
	info := SandboxRunInfo{TaskID: "7"}
	ask := func() int {
		t.Helper()
		if _, err := ex.resolveEgressDial(t.Context(), info, false); err != nil {
			t.Fatal(err)
		}
		return len(runner.log)
	}
	ask()
	if n := ask(); n != 1 {
		t.Fatalf("the runner was asked %d times, want a cached answer", n)
	}
	ex.ResetEgressDial()
	if n := ask(); n != 2 {
		t.Errorf("the runner was asked %d times after the reset, want 2", n)
	}
	(*SandboxExecutor)(nil).ResetEgressDial()
}
