package agent

import (
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// The smallest task budgets that still do work, with the default estimates, no
// server cap and a fresh ledger.
func TestBudgetMinimumFreshLedger(t *testing.T) {
	cases := []struct {
		name           string
		task, intent   Budget
		dispatch, plan bool
	}{
		{"1 token", NewBudget(1, 0), NewBudget(0, 0), false, false},
		{"20000 tokens", NewBudget(20_000, 0), NewBudget(0, 0), false, false},
		{"49999 tokens", NewBudget(49_999, 0), NewBudget(0, 0), false, false},
		{"50000 tokens", NewBudget(50_000, 0), NewBudget(0, 0), true, true},
		{"60000 tokens", NewBudget(60_000, 0), NewBudget(0, 0), true, true},
		{"1 turn", NewBudget(0, 1), NewBudget(0, 0), false, false},
		{"9 turns", NewBudget(0, 9), NewBudget(0, 0), false, false},
		{"10 turns", NewBudget(0, 10), NewBudget(0, 0), true, true},
		{"12 turns", NewBudget(0, 12), NewBudget(0, 0), true, true},
		// A lower intent cap lowers the worker estimate. The wrap-up reserve
		// plus one planner round then sets the planning threshold.
		{"intent cap, at token reserve", NewBudget(20_000, 0), NewBudget(10_000, 0), false, false},
		{"intent cap, above token reserve", NewBudget(20_001, 0), NewBudget(10_000, 0), true, false},
		{"intent cap, 29999 tokens", NewBudget(29_999, 0), NewBudget(10_000, 0), true, false},
		{"intent cap, 30000 tokens", NewBudget(30_000, 0), NewBudget(10_000, 0), true, true},
		{"intent cap, at turn reserve", NewBudget(0, 2), NewBudget(0, 3), false, false},
		{"intent cap, 3 turns", NewBudget(0, 3), NewBudget(0, 3), true, false},
		{"intent cap, 4 turns", NewBudget(0, 4), NewBudget(0, 3), true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := NewBudgetLedger(tc.task, tc.intent).State()
			if st.Dispatch != tc.dispatch || st.Plan != tc.plan {
				t.Fatalf("dispatch=%v plan=%v, want dispatch=%v plan=%v", st.Dispatch, st.Plan, tc.dispatch, tc.plan)
			}
		})
	}
}

// A planner round of 10,000 tokens and 2 turns comes out of the budget before
// the first worker, so a budget that could just plan may not dispatch.
func TestBudgetMinimumAfterPlannerRound(t *testing.T) {
	cases := []struct {
		name     string
		task     Budget
		dispatch bool
	}{
		{"50000 tokens", NewBudget(50_000, 0), false},
		{"59999 tokens", NewBudget(59_999, 0), false},
		{"60000 tokens", NewBudget(60_000, 0), true},
		{"10 turns", NewBudget(0, 10), false},
		{"11 turns", NewBudget(0, 11), false},
		{"12 turns", NewBudget(0, 12), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := NewBudgetLedger(tc.task, NewBudget(0, 0))
			m := l.StartPlannerRound(false)
			m.Record(llm.Usage{InputTokens: 10_000})
			m.Record(llm.Usage{})
			m.Finish()
			if st := l.State(); st.Dispatch != tc.dispatch {
				t.Fatalf("dispatch=%v, want %v (spent %+v)", st.Dispatch, tc.dispatch, st.Spent)
			}
		})
	}
}
