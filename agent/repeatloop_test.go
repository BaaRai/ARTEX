package agent

import "testing"

// A successful goal_met must not be cut short by the detector: the planner's
// terminal-proof provider ends the run via KindResult (completed reason,
// result activity, usage). Refused repeats still trip the loop guard.
func TestRepeatLoopGoalMetSuccessPassesThrough(t *testing.T) {
	d := newRepeatLoopDetector()
	d.onToolUse("1", "goal_met", `{"reason":"done"}`)
	if err := d.onToolResult("1", "acknowledged: goal marked met", false); err != nil {
		t.Fatalf("successful goal_met must pass through, got %v", err)
	}
	for i := 2; i <= 4; i++ {
		id := string(rune('0' + i))
		d.onToolUse(id, "goal_met", `{"reason":"done"}`)
		err := d.onToolResult(id, "goal_met already acknowledged in this round", true)
		if i < 4 && err != nil {
			t.Fatalf("refused repeat %d: unexpected %v", i, err)
		}
		if i == 4 && err == nil {
			t.Fatal("third refused goal_met repeat must trip repeat loop")
		}
	}
}

// Productive intervening work resets traffic_search counts: search, inspect
// a distinct record, record a new fact, search again — repeatedly — is work,
// not a loop. Interleaved calls with no new progress do not reset.
func TestRepeatLoopProgressResetsCounts(t *testing.T) {
	d := newRepeatLoopDetector()
	call := func(id, tool, in, out string) error {
		d.onToolUse(id, tool, in)
		return d.onToolResult(id, out, false)
	}
	for round := 0; round < 4; round++ {
		r := string(rune('a' + round))
		if err := call(r+"s", "traffic_search", `{"host":"a.example"}`, `[{"id":1}]`); err != nil {
			t.Fatalf("round %d search tripped despite progress: %v", round, err)
		}
		if err := call(r+"g", "traffic_get", `{"id":`+string(rune('1'+round))+`}`, `{"id":`+string(rune('1'+round))+`,"body":"x"}`); err != nil {
			t.Fatal(err)
		}
		if err := call(r+"f", "record_fact", `{"facts":[{"summary":"fact `+r+`"}]}`, `{"ids":[`+string(rune('1'+round))+`]}`); err != nil {
			t.Fatal(err)
		}
	}
	// Same traffic_get result repeated is not new progress: counts survive.
	d2 := newRepeatLoopDetector()
	call2 := func(id, tool, in, out string) error {
		d2.onToolUse(id, tool, in)
		return d2.onToolResult(id, out, false)
	}
	_ = call2("1", "traffic_search", `{"host":"a.example"}`, `[]`)
	_ = call2("2", "traffic_get", `{"id":1}`, `{"id":1}`)
	_ = call2("3", "traffic_search", `{"host":"a.example"}`, `[]`)
	_ = call2("4", "traffic_search", `{"host":"a.example"}`, `[]`)
	_ = call2("5", "traffic_get", `{"id":1}`, `{"id":1}`)
	if err := call2("6", "traffic_search", `{"host":"a.example"}`, `[]`); err == nil {
		t.Fatal("repeats without new progress must still trip")
	}
}

func TestRepeatLoopTaskBrief(t *testing.T) {
	d := newRepeatLoopDetector()
	for i := 1; i <= 3; i++ {
		id := string(rune('0' + i))
		d.onToolUse(id, "task_brief", `{}`)
		err := d.onToolResult(id, `{"active_goals":[]}`, false)
		if i < 3 && err != nil {
			t.Fatalf("call %d: unexpected %v", i, err)
		}
		if i == 3 && err == nil {
			t.Fatal("third identical task_brief must trip repeat loop")
		}
	}
	// An intervening different tool resets the streak.
	d2 := newRepeatLoopDetector()
	d2.onToolUse("a", "task_brief", `{}`)
	_ = d2.onToolResult("a", "x", false)
	d2.onToolUse("b", "list_goals", `{}`)
	d2.onToolUse("c", "task_brief", `{}`)
	if err := d2.onToolResult("c", "x", false); err != nil {
		t.Fatalf("streak should reset, got %v", err)
	}
}

func TestRepeatLoopTrafficSearchInterleaved(t *testing.T) {
	d := newRepeatLoopDetector()
	inputs := []string{`{"host":"a.example","body_contains":"GET"}`, `{"host":"a.example","body_contains":"HEAD"}`}
	for i := 0; i < 3; i++ {
		for j, in := range inputs {
			id := string(rune('a' + i*2 + j))
			d.onToolUse(id, "traffic_search", in)
			err := d.onToolResult(id, "[]", false)
			if i < 2 && err != nil {
				t.Fatalf("round %d variant %d: %v", i, j, err)
			}
			if i == 2 && j == 0 && err == nil {
				t.Fatal("third identical traffic_search must trip")
			}
		}
	}
	// Changed output (new traffic) does not trip.
	d2 := newRepeatLoopDetector()
	for i, out := range []string{"[1]", "[1,2]", "[1,2,3]"} {
		id := string(rune('x' + i))
		d2.onToolUse(id, "traffic_search", `{"host":"a.example"}`)
		if err := d2.onToolResult(id, out, false); err != nil {
			t.Fatalf("changed output tripped: %v", err)
		}
	}
}

func TestRepeatLoopRecordFactInterleaved(t *testing.T) {
	d := newRepeatLoopDetector()
	in := `{"facts":[{"summary":"same fact","detail":"same detail"}]}`
	for i := 0; i < 3; i++ {
		id := string(rune('a' + i))
		d.onToolUse(id, "record_fact", in)
		err := d.onToolResult(id, `{"ids":[42],"already_recorded":[0]}`, false)
		if i < 2 && err != nil {
			t.Fatalf("call %d: %v", i+1, err)
		}
		if i == 2 && err == nil {
			t.Fatal("third identical record_fact must trip repeat loop")
		}
		d.onToolUse(id+"x", "Bash", `{"command":"true"}`)
	}
	// Distinct facts do not trip.
	d2 := newRepeatLoopDetector()
	for i, sum := range []string{"fact one", "fact two", "fact three"} {
		id := string(rune('x' + i))
		d2.onToolUse(id, "record_fact", `{"facts":[{"summary":"`+sum+`"}]}`)
		if err := d2.onToolResult(id, `{"ids":[1]}`, false); err != nil {
			t.Fatalf("distinct fact tripped: %v", err)
		}
	}
}
