package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The seeded destructive-command deny rules judge commands, not file data:
// writing a report or a helper script that mentions rm -rf must not be
// refused, while the same text as an actual command still is.
func TestBuiltinDestructiveRulesSkipFileContent(t *testing.T) {
	t.Parallel()
	patterns := db.BuiltinDestructiveCommandPatterns()
	var rules []db.InterceptRule
	for name, pattern := range patterns {
		rules = append(rules, db.InterceptRule{
			Name: name, Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex",
			Pattern: pattern, Action: "deny", Message: "blocked by " + name,
		})
	}
	if len(rules) == 0 {
		t.Fatal("no built-in destructive command patterns")
	}
	ic := &Interceptor{}
	ic.SetRulesForTest(rules)

	pass := []struct{ tool, input string }{
		{"Write", `{"file_path":"report.md","content":"cleanup uses rm -rf ./scratch and mentions shutdown"}`},
		{"Write", `{"file_path":"cleanup.sh","content":"#!/bin/sh\nrm -rf ./scratch\n"}`},
		{"Edit", `{"file_path":"report.md","old_string":"x","new_string":"never run rm -rf /etc by hand"}`},
		{"MultiEdit", `{"file_path":"report.md","edits":[{"old_string":"x","new_string":"find . -delete is also destructive"}]}`},
	}
	for _, tc := range pass {
		if dec, ok := ic.Match(tc.tool, []byte(tc.input)); ok {
			t.Errorf("%s %s: matched %q, want no match", tc.tool, tc.input, dec.RuleName)
		}
		if dec, ok := ic.MatchBuiltin(tc.tool, []byte(tc.input)); ok {
			t.Errorf("MatchBuiltin %s %s: matched %q, want no match", tc.tool, tc.input, dec.RuleName)
		}
	}

	block := []struct{ tool, input, wantSnippet string }{
		{"Bash", `{"command":"rm -rf /etc"}`, "rm -rf"},
		{"Bash", `{"command":"rm -rf ./scratch"}`, "rm -rf"},
		{"Monitor", `{"command":"rm -rf /etc"}`, "rm -rf"},
		{"py_exec", `{"code":"import shutil; shutil.rmtree('/etc')"}`, "rmtree"},
	}
	for _, tc := range block {
		dec, ok := ic.Match(tc.tool, []byte(tc.input))
		if !ok || dec.Action != "deny" {
			t.Errorf("%s %s: got %+v ok=%v, want deny", tc.tool, tc.input, dec, ok)
			continue
		}
		if !strings.Contains(dec.Message, tc.wantSnippet) {
			t.Errorf("%s %s: message %q does not name the matched text %q", tc.tool, tc.input, dec.Message, tc.wantSnippet)
		}
	}
}

// An operator-edited built-in row or a custom rule keeps its raw semantics:
// only the exact seeded name and pattern are scoped to commands.
func TestEditedOrCustomDestructiveRuleStillScansFileContent(t *testing.T) {
	t.Parallel()
	patterns := db.BuiltinDestructiveCommandPatterns()
	seeded := patterns["[built-in] Recursive force delete rm -rf"]
	if seeded == "" {
		t.Fatal("seeded rm -rf pattern missing")
	}
	for _, rule := range []db.InterceptRule{
		{Name: "[built-in] Recursive force delete rm -rf", Pattern: `\brm\s+-rf\b`},
		{Name: "operator rm rule", Pattern: seeded},
	} {
		rule.Enabled, rule.Priority = true, 100
		rule.MatchTarget, rule.MatchType, rule.Action = "tool_input", "regex", "deny"
		ic := &Interceptor{}
		ic.SetRulesForTest([]db.InterceptRule{rule})
		input := []byte(`{"file_path":"cleanup.sh","content":"rm -rf ./scratch"}`)
		if _, ok := ic.Match("Write", input); !ok {
			t.Errorf("rule %q pattern %q: Write content not matched, want raw semantics kept", rule.Name, rule.Pattern)
		}
	}
}
