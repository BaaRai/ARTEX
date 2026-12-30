package server

import (
	"encoding/json"
	"testing"
)

// The UI reads the task's own budget from the DTO. 0 means "not set" and is
// still sent, and different numbers show a swapped field.
func TestTaskDTOBudget(t *testing.T) {
	cases := []struct {
		name          string
		tokens, turns int64
	}{
		{"both", 70_000, 13},
		{"unset", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(taskDTO(&Task{ID: "7", BudgetTokens: tc.tokens, BudgetTurns: tc.turns}, "running"))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]int64{"budget_tokens": tc.tokens, "budget_turns": tc.turns} {
				if v, ok := got[key].(float64); !ok || int64(v) != want {
					t.Errorf("%s = %v (present=%v), want %d", key, got[key], ok, want)
				}
			}
		})
	}
}
