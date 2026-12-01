package server

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// A scaled-to-zero task keeps its last-applied scope and counts neither as
// healthy nor as failing: "N of M healthy" uses summary.expected.
func TestSandboxOverviewSummaryAndLastAppliedScope(t *testing.T) {
	ready := sandbox.ComponentStatus{State: "Running", Ready: true}
	client := healthyClient(
		sandbox.TaskStatus{TaskID: "1", Tracked: true, Worker: ready, Proxy: ready, ScalingState: sandbox.ScaleStateActive,
			ScopeSource: sandbox.ScopeSourceLive, Health: sandbox.HealthHealthy},
		sandbox.TaskStatus{TaskID: "2", Tracked: true, ScalingState: sandbox.ScaleStateZero,
			Worker: sandbox.ComponentStatus{State: sandbox.StateMissing}, Proxy: sandbox.ComponentStatus{State: sandbox.StateMissing},
			ScopeDomains: []string{"app.example.net"}, ScopeKnown: true, ScopeSource: sandbox.ScopeSourceLastApplied, Health: sandbox.HealthScaledToZero},
		// From a runner that predates health: the panel classifies it.
		sandbox.TaskStatus{TaskID: "3", Tracked: true, ScalingState: sandbox.ScaleStateActive, Worker: ready,
			Proxy: sandbox.ComponentStatus{State: "Pending"}},
	)
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client, auditRoot: t.TempDir()}
	out, raw := getOverview(t, s)
	want := sandbox.TaskSummary{Total: 3, Expected: 2, Healthy: 1, Degraded: 1, ScaledToZero: 1}
	if out.Summary != want {
		t.Fatalf("summary = %+v, want %+v", out.Summary, want)
	}
	if t2 := out.Tasks[1]; !reflect.DeepEqual(t2.ScopeDomains, []string{"app.example.net"}) || t2.ScopeSource != sandbox.ScopeSourceLastApplied || t2.Health != sandbox.HealthScaledToZero {
		t.Fatalf("task 2 = %+v", t2.TaskStatus)
	}
	if out.Tasks[2].Health != sandbox.HealthDegraded {
		t.Fatalf("task 3 health = %q", out.Tasks[2].Health)
	}
	for _, k := range []string{`"summary":{"total":3,"expected":2,"healthy":1,"degraded":1,"starting":0,"queued":0,"scaled_to_zero":1}`, `"scope_known":true,"scope_source":"last_applied"`, `"health":"scaled_to_zero"`} {
		if !strings.Contains(raw, k) {
			t.Fatalf("overview is missing %s: %s", k, raw)
		}
	}
}
