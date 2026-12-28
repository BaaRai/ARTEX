package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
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
