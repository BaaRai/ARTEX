package agent

import "testing"

func TestRepeatLoopGoalMetTerminal(t *testing.T) {
	d := newRepeatLoopDetector()
	d.onToolUse("1", "goal_met", `{"reason":"done"}`)
	if err := d.onToolResult("1", "acknowledged: goal marked met", false); err != ErrGoalMetTerminal {
		t.Fatalf("want ErrGoalMetTerminal, got %v", err)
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
