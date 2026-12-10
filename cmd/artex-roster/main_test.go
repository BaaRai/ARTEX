package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func shipped(t *testing.T) map[string][]string {
	t.Helper()
	spec, err := loadRoster(filepath.Join("..", "..", "scripts", "roster.json"))
	if err != nil {
		t.Fatalf("load shipped roster: %v", err)
	}
	if err := validate(spec); err != nil {
		t.Fatalf("shipped roster is invalid: %v", err)
	}
	out := map[string][]string{}
	for _, a := range spec {
		out[a.Key] = a.Tools
	}
	return out
}

// The shipped roster must be valid and complete: twenty agents, unique keys.
func TestShippedRosterIsValid(t *testing.T) {
	if got := len(shipped(t)); got != 20 {
		t.Fatalf("roster has %d agents, want 20", got)
	}
}

// Every bound tool must exist in the built-in catalog. A typo would bind
// nothing and leave the agent silently crippled.
func TestShippedRosterToolKeysExist(t *testing.T) {
	known := map[string]bool{}
	for _, s := range agent.BuiltinToolSeeds() {
		known[s.Key] = true
	}
	for key, tools := range shipped(t) {
		for _, tool := range tools {
			if !known[tool] {
				t.Errorf("%s: tool %q is not in the built-in catalog", key, tool)
			}
		}
	}
}

// The isolation matrix is the point of the roster: the verifier cannot scan or
// create findings, and the swarm cannot create findings. If this test fails,
// the separation of duties the design depends on has been broken.
func TestRosterIsolation(t *testing.T) {
	spec := shipped(t)
	for _, c := range []struct{ agent, tool string }{
		{"verifier", "network_access"},
		{"verifier", "report_finding"},
		{"pentest_swarm", "report_finding"},
		{"triage", "network_access"},
		{"reporter", "network_access"},
	} {
		if slices.Contains(spec[c.agent], c.tool) {
			t.Errorf("%s must not have %q", c.agent, c.tool)
		}
	}
	// The retester must be able to reproduce, and the verifier must see findings.
	if !slices.Contains(spec["retester"], "network_access") {
		t.Error("retester needs network_access to reproduce a finding")
	}
	if !slices.Contains(spec["verifier"], "list_findings") {
		t.Error("verifier needs list_findings")
	}
}
