package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/llmreplay"
)

func TestDryRunFixtureIsServedWithoutLabMappings(t *testing.T) {
	s := startServe(t, nil, "--fixture", filepath.Join("..", "..", "testdata", "fixtures", "dryrun-graph-only.json"))
	code, body := s.post("/v1/chat/completions",
		`{"model":"m","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}]}`,
		map[string]string{"X-Session-Id": "exp1-planner"})
	if code != 200 || !strings.Contains(body, "add_intent") {
		t.Fatalf("the planner lane did not answer with its first step: %d %s", code, body)
	}
	if o := s.stop(); o.code != 0 {
		t.Errorf("exit %d: %s", o.code, o.stderr)
	}
}

func TestDryRunFixtureUsesGraphToolsOnly(t *testing.T) {
	fx, err := llmreplay.LoadFile(filepath.Join("..", "..", "testdata", "fixtures", "dryrun-graph-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	if v := llmreplay.Lint(fx); len(v) > 0 {
		t.Fatalf("the linter refuses the fixture: %v", v)
	}
	b, _ := json.Marshal(fx)
	if strings.Contains(string(b), "{{") {
		t.Error("the fixture holds a placeholder")
	}
	n := 0
	for _, l := range fx.Lanes {
		for _, st := range l.Steps {
			if st.Respond == nil {
				continue
			}
			for _, tc := range st.Respond.ToolCalls {
				n++
				if !graphTools[tc.Name] {
					t.Errorf("lane %s calls %s, which is not a graph tool", l.Name, tc.Name)
				}
				if tc.Name == "Bash" || tc.Name == "WebFetch" {
					t.Errorf("lane %s calls %s", l.Name, tc.Name)
				}
			}
		}
	}
	if n == 0 {
		t.Error("the fixture calls no tool")
	}
}
