package egress

import (
	"fmt"
	"testing"
	"time"
)

func TestGovernorHostSweepEvictsIdlePastCap(t *testing.T) {
	g := New(Profile{RPS: 5, Burst: 10, MaxGlobal: 4, MaxPerHost: 2})
	old := time.Now().Add(-hostIdleSweepAge - time.Minute)
	for i := 0; i < maxGovernorHosts; i++ {
		g.hosts[fmt.Sprintf("h%d.example", i)] = &hostState{slots: make(chan struct{}, 1), tokens: float64(g.p.Burst), last: old}
	}
	// An active host must survive the sweep.
	g.hosts["active.example"] = &hostState{slots: make(chan struct{}, 1), tokens: float64(g.p.Burst), last: old, inflight: 1}

	g.host("new.example")

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.hosts["active.example"]; !ok {
		t.Fatal("active host state was evicted")
	}
	if _, ok := g.hosts["h0.example"]; ok {
		t.Fatal("idle host state survived the sweep past the cap")
	}
	if _, ok := g.hosts["new.example"]; !ok {
		t.Fatal("new host state missing")
	}
}
