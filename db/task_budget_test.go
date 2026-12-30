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

// Different token and turn numbers, so a swapped column shows up. Needs
// PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestTaskBudgetPersists(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	for _, tc := range []struct {
		name          string
		tokens, turns int64
	}{
		{"both", 70_000, 13},
		{"tokens only", 70_000, 0},
		{"turns only", 0, 13},
		{"inherit", 0, 0},
		{"largest", MaxTaskBudget, MaxTaskBudget - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created, err := d.CreateTaskWithOptions("budget persist", "budget persist", TaskCreateOptions{BudgetTokens: tc.tokens, BudgetTurns: tc.turns})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = d.DeleteTask(created.ID) })
			check := func(path string, got *Task) {
				t.Helper()
				if got == nil || got.BudgetTokens != tc.tokens || got.BudgetTurns != tc.turns {
					t.Fatalf("%s: task = %+v, want budget %d / %d", path, got, tc.tokens, tc.turns)
				}
			}
			check("create", created)
			got, err := d.GetTask(created.ID)
			if err != nil {
				t.Fatal(err)
			}
			check("get", got)
			list, err := d.ListTasks()
			if err != nil {
				t.Fatal(err)
			}
			var listed *Task
			for _, task := range list {
				if task.ID == created.ID {
					listed = task
				}
			}
			check("list", listed)
		})
	}
}
