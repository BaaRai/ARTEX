package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

type fakeSandboxEgress struct {
	set      string
	restored int
	err      error
}

func (f *fakeSandboxEgress) SetEgressUpstreamProxy(ctx context.Context, proxy string) error {
	f.set = proxy
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.err
}

func (f *fakeSandboxEgress) RestoreStartupEgressUpstream(ctx context.Context) error {
	f.restored++
	if err := ctx.Err(); err != nil {
		return err
	}
	return f.err
}

func TestApplySandboxProxyPushesAndRestores(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applySkipped {
		t.Fatalf("no runner: %s", got)
	}
	m.setSandboxEgress(sink)
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applyOK {
		t.Fatalf("push: %s", got)
	}
	if sink.set != "socks5://proxy.example:1080" {
		t.Fatalf("runner got %q", sink.set)
	}
	if got := m.applySandboxProxy("http://proxy.example"); got != applyOK || sink.set != "http://proxy.example:80" {
		t.Fatalf("default port: step=%s runner=%q", got, sink.set)
	}
	if got := m.applySandboxProxy(""); got != applyOK || sink.restored != 1 {
		t.Fatalf("clear restored=%d step=%s", sink.restored, got)
	}
	sink.err = context.DeadlineExceeded
	if got := m.applySandboxProxy("socks5://proxy.example:1080"); got != applyFailed {
		t.Fatalf("failure: %s", got)
	}
}

func TestProxyFailoverPlanSkipsDisabledAndKeepsOrder(t *testing.T) {
	entries := []db.ProxyPoolEntry{
		{ID: 1, Enabled: true, Address: "socks5://one.example:1080"},
		{ID: 2, Enabled: true, Active: true, Address: "socks5://two.example:1080"},
		{ID: 3, Enabled: false, Address: "socks5://three.example:1080"},
		{ID: 4, Enabled: true, Address: ""},
		{ID: 5, Enabled: true, Address: "socks5://five.example:1080"},
	}
	active, next := proxyFailoverPlan(entries)
	if active == nil || active.ID != 2 {
		t.Fatalf("active = %+v", active)
	}
	if len(next) != 2 || next[0].ID != 5 || next[1].ID != 1 {
		t.Fatalf("candidates = %+v", next)
	}
}

func TestApplySandboxProxyStopsWhenTheServerContextEnds(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	m.setSandboxEgress(sink)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := m.applySandboxProxyContext(ctx, "socks5://proxy.example:1080"); got != applyFailed {
		t.Fatalf("cancelled apply: %s", got)
	}
}

func TestSyncSandboxProxyRestoresAnEmptySetting(t *testing.T) {
	sink := &fakeSandboxEgress{}
	m := &Manager{}
	m.setSandboxEgress(sink)
	s := &Server{m: m}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.syncSandboxProxy(ctx)
	if sink.restored != 1 {
		t.Fatalf("restored=%d, want the startup upstream restored", sink.restored)
	}
}

// A candidate the runner cannot take must not end the whole failover: a healthy
// entry further down the list is still worth activating. This asserts the shape
// of the loop, which is what decides whether the search continues: an activation
// refused for the pool error is skipped, and every other error stops it.
func TestProxyFailoverTreatsAnInvalidCandidateAsSkippable(t *testing.T) {
	cases := []struct {
		name string
		err  error
		skip bool
	}{
		{"pool moved", db.ErrProxyPoolMoved, true},
		{"invalid for the runner", db.ErrProxyPoolInvalid, true},
		{"anything else", errors.New("runner unavailable"), false},
		{"no error", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := failoverSkipsCandidate(tc.err)
			if got != tc.skip {
				t.Errorf("failoverSkipsCandidate(%v) = %v, want %v", tc.err, got, tc.skip)
			}
		})
	}
}

// An invalid entry really is refused with the pool error the loop keys on, not
// with a generic failure that would stop the search.
func TestProxyPoolActivationReportsThePoolErrorForARunnerRejectedAddress(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() { pg.Exec(`DELETE FROM proxy_pool WHERE label LIKE 't-ppinv-%'`) }
	clean()
	t.Cleanup(func() {
		if err := s.m.SetGlobalProxy(""); err != nil {
			t.Errorf("clear the global proxy: %v", err)
		}
		clean()
	})

	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(nil) })

	resp := request("POST", "/api/proxy-pool", `{"label":"t-ppinv-a","address":"http://127.0.0.1:8080","enabled":true}`)
	if resp.Code != 200 {
		t.Fatalf("create: HTTP %d %s", resp.Code, resp.Body.String())
	}
	entry := decodeProxyPoolDTO(t, resp.Body.Bytes())

	if _, _, err := s.m.ActivateProxyPoolEntry(entry.ID); !errors.Is(err, db.ErrProxyPoolInvalid) {
		t.Fatalf("activation error = %v, want ErrProxyPoolInvalid so the failover skips it", err)
	}
	if got := s.m.GlobalProxy(); got != "" {
		t.Errorf("the rejected entry became the global proxy: %q", got)
	}
}
