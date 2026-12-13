package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/skill"
)

// toolKeyRe matches the two idioms that declare a tool key.
var toolKeyRe = regexp.MustCompile(`(?:Name:\s*|readTool\(|writeTool\(|roTool\(|wrTool\()"([a-z][a-z0-9_]*)"`)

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

// Every bound tool must be defined by this repository. A typo would bind
// nothing and leave the agent silently crippled.
//
// The tool surface is split across packages — agent.BuiltinToolSeeds holds the
// agent-owned tools, traffic.SeedToolMetas the capture readers, and the server
// adds the finding and retest tools — so the check scans the source tree for
// the key instead of trusting one catalog.
func TestShippedRosterToolKeysExist(t *testing.T) {
	known := map[string]bool{}
	for _, s := range agent.BuiltinToolSeeds() {
		known[s.Key] = true
	}
	for _, s := range traffic.SeedToolMetas() {
		known[s.Name()] = true
	}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "data", "web", "vendor":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		for _, m := range toolKeyRe.FindAllSubmatch(src, -1) {
			known[string(m[1])] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan tool definitions: %v", err)
	}
	for key, tools := range shipped(t) {
		for _, tool := range tools {
			if !known[tool] {
				t.Errorf("%s: tool %q is not defined anywhere in the source", key, tool)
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

// The isolation matrix is the point of the roster. Network reach is task-scoped
// and ambient — every agent gets Bash through defaultTools — so the separation
// that can be enforced is the server-side tool surface: who may create findings,
// who may manufacture evidence, and who may only read it.
func TestRosterIsolation(t *testing.T) {
	spec := shipped(t)
	for _, c := range []struct{ agent, tool string }{
		{"verifier", "report_finding"},
		{"verifier", "bind_finding_traffic"},
		{"verifier", "ingest_scan_output"},
		{"pentest_swarm", "report_finding"},
		{"triage", "report_finding"},
		{"retester", "report_finding"},
	} {
		if slices.Contains(spec[c.agent], c.tool) {
			t.Errorf("%s must not have %q", c.agent, c.tool)
		}
	}
	// Each role needs the tools its job depends on: a verifier that cannot read
	// the bound traffic cannot verify, and a retester without the retest tools
	// cannot retest.
	for _, c := range []struct{ agent, tool string }{
		{"verifier", "get_finding_traffic"},
		{"verifier", "list_findings"},
		{"reporter", "bind_finding_traffic"},
		{"reporter", "update_finding_report"},
		{"retester", "get_finding_retest_context"},
		{"retester", "record_finding_retest_result"},
		{"web_client", "report_finding"},
		{"web_client", "traffic_get"},
	} {
		if !slices.Contains(spec[c.agent], c.tool) {
			t.Errorf("%s needs %q", c.agent, c.tool)
		}
	}
}
