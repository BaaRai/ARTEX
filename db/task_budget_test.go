package db

import (
	"errors"
	"math"
	"testing"
)

func TestValidateTaskBudgetBounds(t *testing.T) {
	cases := []struct {
		name          string
		tokens, turns int64
		ok            bool
	}{
		{"zero inherits", 0, 0, true},
		{"one", 1, 1, true},
		{"largest explicit cap", MaxTaskBudget, MaxTaskBudget, true},
		{"max int64 - 1 tokens", math.MaxInt64 - 1, 0, true},
		{"negative tokens", -1, 0, false},
		{"negative turns", 0, -1, false},
		{"min int64", math.MinInt64, 0, false},
		{"unlimited sentinel tokens", math.MaxInt64, 0, false},
		{"unlimited sentinel turns", 0, math.MaxInt64, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTaskBudget(tc.tokens, tc.turns)
			if tc.ok && err != nil {
				t.Fatalf("ValidateTaskBudget(%d, %d) = %v, want nil", tc.tokens, tc.turns, err)
			}
			if !tc.ok && !errors.Is(err, ErrTaskBudgetInvalid) {
				t.Fatalf("ValidateTaskBudget(%d, %d) = %v, want ErrTaskBudgetInvalid", tc.tokens, tc.turns, err)
			}
		})
	}
}

// TestCreateTaskRejectsInvalidBudgetBeforeWriting checks that the store refuses
// an invalid budget itself, instead of coercing it, before opening a
// transaction. A zero-value DB would panic on any database access.
func TestCreateTaskRejectsInvalidBudgetBeforeWriting(t *testing.T) {
	for _, opts := range []TaskCreateOptions{
		{BudgetTokens: -1},
		{BudgetTurns: -1},
		{BudgetTokens: math.MaxInt64},
		{BudgetTurns: math.MaxInt64},
	} {
		if _, err := (&DB{}).CreateTaskWithOptions("budget", "budget", opts); !errors.Is(err, ErrTaskBudgetInvalid) {
			t.Fatalf("CreateTaskWithOptions(%+v) error = %v, want ErrTaskBudgetInvalid", opts, err)
		}
	}
}
