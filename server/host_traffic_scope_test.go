package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

func TestHostTrafficToolsRequireTaskAttribution(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{traffic: tr, trafficOn: true}
	if got := m.HostTools(context.Background()); len(got) != 0 {
		t.Fatalf("unattributed run received %d traffic tools", len(got))
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 101})
	if got := m.HostTools(ctx); len(got) != len(tr.Tools()) {
		t.Fatalf("task run received %d traffic tools, want %d", len(got), len(tr.Tools()))
	}
}
