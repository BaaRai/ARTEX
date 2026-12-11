package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
)

func shippedSpec(t *testing.T) []db.RosterAgent {
	t.Helper()
	spec, err := loadRoster(filepath.Join("..", "..", "scripts", "roster.json"))
	if err != nil {
		t.Fatalf("load shipped roster: %v", err)
	}
	if err := validate(spec); err != nil {
		t.Fatalf("shipped roster is invalid: %v", err)
	}
	return spec
}

func shipped(t *testing.T) map[string][]string {
	out := map[string][]string{}
	for _, a := range shippedSpec(t) {
		out[a.Key] = a.Tools
	}
	return out
}

// The shipped roster must be valid and complete: twenty agents, unique keys.
func TestShippedRosterIsValid(t *testing.T) {
	if got := len(shippedSpec(t)); got != 20 {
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

// Every skill the roster names must exist on disk, or the seed binds a skill
// the agent can never invoke.
func TestShippedRosterSkillsExist(t *testing.T) {
	if err := validateSkills(shippedSpec(t), filepath.Join("..", "..", "skills")); err != nil {
		t.Fatal(err)
	}
}

// The packs must load through the real loader: a frontmatter mistake makes a
// skill silently disappear from the registry, which no roster check would catch.
func TestSkillPacksLoad(t *testing.T) {
	reg, err := skill.LoadDir(filepath.Join("..", "..", "skills"))
	if err != nil {
		t.Fatalf("load skills: %v", err)
	}
	seen := map[string]bool{}
	for _, a := range shippedSpec(t) {
		for _, name := range a.Skills {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	slices.Sort(names)
	if len(names) == 0 {
		t.Fatal("roster references no skills")
	}
	for _, name := range names {
		s, ok := reg.Get(name)
		if !ok {
			t.Errorf("skill %q did not load (frontmatter name must match the directory)", name)
			continue
		}
		if s.Name != name {
			t.Errorf("skill %q loaded as %q", name, s.Name)
		}
		if strings.TrimSpace(s.Description) == "" {
			t.Errorf("skill %q has an empty description", name)
		}
		if strings.TrimSpace(s.Instructions) == "" {
			t.Errorf("skill %q has no instructions", name)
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
