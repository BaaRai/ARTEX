package agent

import (
	"context"
	"errors"
	"testing"
)

func TestFailLoopDetector(t *testing.T) {
	type step struct {
		id      string
		tool    string
		input   string
		output  string
		isError bool
		want    bool // onToolResult returns a *FailLoopError on this step
		noUse   bool // no onToolUse for this id: the result arrives with no pending call
	}
	cases := []struct {
		name  string
		steps []step
	}{
		{
			name: "three_identical_failures_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "ls: cannot access '/nope': No such file or directory\n\n[exit code 2]", isError: true, want: true},
			},
		},
		{
			name: "two_failures_do_not_trigger",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			name: "different_inputs_do_not_accumulate",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /c"}`, output: "missing", isError: true},
			},
		},
		{
			name: "same_call_failing_three_times_triggers_even_when_interleaved",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /b"}`, output: "missing", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /a"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "different_error_text_does_not_accumulate",
			steps: []step{
				{id: "1", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
				{id: "2", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "connection refused", isError: true},
				{id: "3", tool: "WebFetch", input: `{"url":"https://x.ctf/api"}`, output: "timeout after 5s", isError: true},
			},
		},
		{
			name: "success_on_same_call_resets_count",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "ok 200"},
				{id: "4", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"curl -s https://x.ctf"}`, output: "refused", isError: true},
			},
		},
		{
			name: "interleaved_other_tools_do_not_hide_the_loop",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Read", input: `{"file_path":"/etc/hostname"}`, output: "other error", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "4", tool: "Read", input: `{"file_path":"/etc/hosts"}`, output: "another error", isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
		{
			name: "untrusted_fence_nonce_differences_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT aaaa1111>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT aaaa1111>>>>", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT bbbb2222>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT bbbb2222>>>>", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "<<<UNTRUSTED_OUTPUT cccc3333>>>>\nmissing\n\n[exit code 2]\n<<<END_UNTRUSTED_OUTPUT cccc3333>>>>", isError: true, want: true},
			},
		},
		{
			name: "json_formatting_differences_are_the_same_call",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{ "command" : "ls /nope" }`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: "{\"command\":\"ls /nope\"}", output: "missing", isError: true, want: true},
			},
		},
		{
			name: "results_without_a_pending_call_are_ignored",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "x", tool: "Bash", input: `{"command":"ls /nope"}`, output: "orphan result", isError: true, noUse: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			// A result whose use was never registered (a duplicate result, a
			// result of a cancelled stream) is not a failure of any call: three
			// identical orphan errors must neither trigger the guard nor count
			// toward the threshold of the calls around them.
			name: "orphan_error_results_never_count",
			steps: []step{
				{id: "x1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "orphan result", isError: true, noUse: true},
				{id: "x2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "orphan result", isError: true, noUse: true},
				{id: "x3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "orphan result", isError: true, noUse: true},
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
			},
		},
		{
			// The budget wrap-up hook refuses every non-write-back call with
			// the same message once the intent's budget is spent: three
			// identical refusals must not pause the intent, and they must not
			// hide or clear the real failures around them.
			name: "budget_wrapup_refusals_are_not_counted",
			steps: []step{
				{id: "1", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "2", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true},
				{id: "3", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "4", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "5", tool: "Bash", input: `{"command":"ls /nope"}`, output: "Blocked by hook: " + WorkerBudgetWrapup, isError: true},
				{id: "6", tool: "Bash", input: `{"command":"ls /nope"}`, output: "missing", isError: true, want: true},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newFailLoopDetector()
			for i, st := range tc.steps {
				if !st.noUse {
					d.onToolUse(st.id, st.tool, st.input)
				}
				got := d.onToolResult(st.id, st.output, st.isError)
				if (got != nil) != st.want {
					t.Fatalf("step %d (%s): got triggered=%v (err=%v), want %v", i, st.tool, got != nil, got, st.want)
				}
			}
		})
	}
}

func TestFailLoopErrorMatchesSentinel(t *testing.T) {
	d := newFailLoopDetector()
	d.onToolUse("1", "record_coverage", `{"summary":"x"}`)
	d.onToolResult("1", "record_coverage requires a task context", true)
	d.onToolUse("2", "record_coverage", `{"summary":"x"}`)
	d.onToolResult("2", "record_coverage requires a task context", true)
	d.onToolUse("3", "record_coverage", `{"summary":"x"}`)
	err := d.onToolResult("3", "record_coverage requires a task context", true)
	if err == nil {
		t.Fatal("expected the third identical failure to trigger")
	}
	if !errors.Is(err, ErrFailLoopDetected) {
		t.Fatalf("errors.Is(err, ErrFailLoopDetected) = false for %T", err)
	}
	var flErr *FailLoopError
	if !errors.As(err, &flErr) || flErr.Tool != "record_coverage" || flErr.Count != 3 {
		t.Fatalf("errors.As extraction = %+v, want record_coverage x3", flErr)
	}
}

func TestCanonicalToolInput(t *testing.T) {
	if got, want := canonicalToolInput(`{ "command" : "ls /x" , "b":1}`), `{"b":1,"command":"ls /x"}`; got != want {
		t.Fatalf("canonicalToolInput = %q, want %q", got, want)
	}
	if got, want := canonicalToolInput("  ls    /x \n"), "ls /x"; got != want {
		t.Fatalf("non-JSON canonicalToolInput = %q, want %q", got, want)
	}
}

// TestFailLoopGuardContextScoping pins the worker-only scoping: runs that do
// not set WithFailLoopGuard (planner, chat, goals, main agent) share
// captureRunSession but must not get the guard's early return, which would
// skip their KindResult bookkeeping.
func TestFailLoopGuardContextScoping(t *testing.T) {
	if failLoopGuardFromContext(context.Background()) {
		t.Fatal("failure-loop guard must be off by default")
	}
	if !failLoopGuardFromContext(WithFailLoopGuard(context.Background())) {
		t.Fatal("failure-loop guard must be on after WithFailLoopGuard")
	}
}
