package server

import (
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func TestExtractDeclaredSignalTargetsExcludesAutoScopeAndWideCIDRs(t *testing.T) {
	grants := []db.ScopeEgress{
		{Kind: "domain", Value: "Api.Example.Test."},
		{Kind: "cidr", Value: "203.0.113.7/32"},
		{Kind: "cidr", Value: "198.51.100.0/24"}, // wide CIDR: not a single host
	}
	scopeRows := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "sub.example.test", Source: "operator"},
		{Kind: "subdomain", Domain: "cdn.thirdparty.invalid", Source: "auto"}, // target-derived: must be skipped
		{Kind: "ip", Net: "198.51.100.9/32", Source: "goal"},
		{Kind: "ip", Net: "198.51.100.10/32", Source: "auto"},                 // target-derived: must be skipped
		{Kind: "root_domain", Domain: "api.example.test", Source: "operator"}, // duplicate
	}
	got := extractDeclaredSignalTargets(grants, scopeRows)
	want := []declaredSignalTarget{
		{Host: "api.example.test", IncludeSubdomains: true},
		{Host: "203.0.113.7", IncludeSubdomains: false},
		{Host: "example.test", IncludeSubdomains: true},
		{Host: "sub.example.test", IncludeSubdomains: false},
		{Host: "198.51.100.9", IncludeSubdomains: false},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("extractDeclaredSignalTargets = %+v, want %+v", got, want)
	}
}

// The planner pages through new leads itself and remembers what it showed, so
// the server must hand it every lead, not the same top slice each round.
func TestTaskPassiveTrafficSignalsReturnsEveryLeadPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("passive signals", "probe goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	if _, err := s.m.assets.AddOperatorScope(tid, "root_domain", "example.test", "test"); err != nil {
		t.Fatal(err)
	}
	const leads = 14
	for i := 0; i < leads; i++ {
		if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{
			Method: "GET", URL: fmt.Sprintf("https://app.example.test/export-%c/config.txt", 'a'+i), Status: 200,
			ResponseHeaders: map[string]string{"Content-Type": "text/plain"},
			ResponseBody:    "key=AKIAIOSFODNN7EXAMPLE",
		}); err != nil {
			t.Fatal(err)
		}
	}
	got := s.taskPassiveTrafficSignals(tid)
	if len(got) != leads {
		t.Fatalf("taskPassiveTrafficSignals returned %d leads, want all %d: %+v", len(got), leads, got)
	}
}
