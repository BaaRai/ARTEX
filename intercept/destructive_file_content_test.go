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

// The matched-text suffix belongs to deny refusals only: ask messages persist
// in approval records and allow messages in audit records, and this change
// leaves both exactly as configured.
func TestMatchedTextSuffixOnlyOnDeny(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"ask", "allow", "deny"} {
		ic := &Interceptor{}
		ic.SetRulesForTest([]db.InterceptRule{{
			Name: "operator rm rule", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "regex",
			Pattern: `\brm\s+-rf\b`, Action: action, Message: "configured message",
		}})
		dec, ok := ic.Match("Bash", []byte(`{"command":"rm -rf /etc"}`))
		if !ok || dec.Action != action {
			t.Fatalf("%s: got %+v ok=%v, want %s match", action, dec, ok, action)
		}
		if action == "deny" {
			if !strings.Contains(dec.Message, `(matched "rm -rf")`) {
				t.Errorf("deny: message %q does not name the matched text", dec.Message)
			}
		} else if dec.Message != "configured message" {
			t.Errorf("%s: message %q, want the configured message unchanged", action, dec.Message)
		}
	}
}

// Write-then-invoke is the accepted trade of #2588, stated plainly so a
// maintainer can flip it in one place: file content is not scanned, and a
// later `sh cleanup.sh` is judged on its command text only, not on the
// script body. The destructive-command rules are a tripwire on command
// text; the boundary that keeps `rm -rf /etc` inside a script from touching
// /etc is the Landlock worker policy (landlock.WorkerPolicy: /etc read-only,
// writable only /workspace, /tmp and /home/exec) on a read-only rootfs.
// Scanning script bodies at invocation would need filesystem access, path
// resolution and interpreter coverage this matcher does not have, and the
// pre-existing routes around a content scan (downloaded or generated
// scripts) would remain.
func TestScriptInvocationJudgedOnCommandTextOnly(t *testing.T) {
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
	ic := &Interceptor{}
	ic.SetRulesForTest(rules)
	if dec, ok := ic.Match("Write", []byte(`{"file_path":"cleanup.sh","content":"#!/bin/sh\nrm -rf /etc\n"}`)); ok {
		t.Errorf("Write cleanup.sh: matched %q, want no match", dec.RuleName)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"sh cleanup.sh"}`)); ok {
		t.Errorf("Bash sh cleanup.sh: matched %q, want command-text-only judging", dec.RuleName)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"rm -rf /etc"}`)); !ok || dec.Action != "deny" {
		t.Errorf("Bash rm -rf /etc: got %+v ok=%v, want deny", dec, ok)
	}
}
