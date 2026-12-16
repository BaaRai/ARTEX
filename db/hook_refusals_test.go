package db

import (
	"reflect"
	"testing"
	"time"
)

// HookRefusals returns what the harness wrote when a hook refused a call of
// the intent, and nothing a tool returned.
func TestHookRefusalsOnlyTheHarnessErrorResults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("hook refusals", "tell a refusal from tool output", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	intent, err := s.AddIntent(map[string]any{"summary": "probe the host"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.AddIntent(map[string]any{"summary": "another intent"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "Blocked by hook:"
	for _, a := range []Activity{
		{NodeID: &intent, Kind: "tool_result", IsError: true, Detail: prefix + " [Scope guard] out of scope\nThe call was not executed."},
		{NodeID: &intent, Kind: "tool_result", IsError: true, Detail: prefix + "   second refusal  "},
		// What a tool returned, error or not, framed or not.
		{NodeID: &intent, Kind: "tool_result", IsError: false, Detail: prefix + " printed by a page"},
		{NodeID: &intent, Kind: "tool_result", IsError: true, Detail: "<<<UNTRUSTED_OUTPUT 1a>>>>\n" + prefix + " framed page of a failed fetch\n<<<END_UNTRUSTED_OUTPUT 1a>>>>"},
		{NodeID: &intent, Kind: "tool_result", IsError: true, Detail: "curl: (22) error 403\n" + prefix + " in the body"},
		// Not a tool result, and another intent's refusal.
		{NodeID: &intent, Kind: "text", IsError: true, Detail: prefix + " said by the model"},
		{NodeID: &other, Kind: "tool_result", IsError: true, Detail: prefix + " issued to the other intent"},
	} {
		if _, err := s.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.HookRefusals(intent, prefix)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"second refusal", "[Scope guard] out of scope"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("HookRefusals = %q, want %q", got, want)
	}
	if got, err := s.HookRefusals(0, prefix); err != nil || got != nil {
		t.Fatalf("HookRefusals without an intent = %q, %v", got, err)
	}
}

// A blocked fact whose content comes from the target justifies no wait; the
// same fact from another source still does.
func TestPlanningWaitRefusesTargetResponseFacts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("wait on target content", "unfinished", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	s := d.Exploration(task.ExplorationID)
	fact := func(source string) int64 {
		payload := map[string]any{"summary": "blocked", "outcome": "blocked", "evidence": "403", "revisit_condition": "the operator lifts it"}
		if source != "" {
			payload["source"] = source
		}
		id, err := s.AddNode(KindFact, payload, 5, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for _, source := range []string{"target_response", " Target_Response "} {
		if _, err := s.ValidatePlanningWait(t.Context(), []int64{fact(source)}, "waiting", time.Now()); err == nil {
			t.Errorf("a blocked fact with source %q justified a wait", source)
		}
	}
	for _, source := range []string{"", "inference", "tool_output", "operator_input"} {
		if _, err := s.ValidatePlanningWait(t.Context(), []int64{fact(source)}, "waiting", time.Now()); err != nil {
			t.Errorf("a blocked fact with source %q no longer justifies a wait: %v", source, err)
		}
	}
}
