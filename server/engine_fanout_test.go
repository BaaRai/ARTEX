package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Onda 3.1: the effort-zone rule pinned in the plan —
//
//	AtMargin || HardExhausted            ⇒ 1
//	remaining tokens < 4 × Estimate      ⇒ 2
//	otherwise (or Estimate ≤ 0, or Unlimited) ⇒ 4  (parity com o advisory do prompt)
func TestFanoutCapForZones(t *testing.T) {
	huge := agent.Budget{Tokens: 800_000_000, Turns: agent.Unlimited}
	cases := []struct {
		name string
		b    agent.BudgetState
		want int
	}{
		{"normal zone", agent.BudgetState{Remaining: huge, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}}, 4},
		{"no runs yet (Estimate zero) stays normal", agent.BudgetState{Remaining: agent.Budget{Tokens: 100, Turns: 1}, Estimate: agent.Spend{}}, 4},
		{"reduced zone below 4x estimate", agent.BudgetState{Remaining: agent.Budget{Tokens: 150_000, Turns: 10}, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}}, 2},
		{"exactly 4x estimate stays normal", agent.BudgetState{Remaining: agent.Budget{Tokens: 200_000, Turns: 10}, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}}, 4},
		{"at margin collapses to single-file", agent.BudgetState{Remaining: agent.Budget{Tokens: 150_000, Turns: 10}, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}, AtMargin: true}, 1},
		{"hard exhausted collapses to single-file", agent.BudgetState{Remaining: huge, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}, HardExhausted: true}, 1},
		{"unlimited remaining stays normal", agent.BudgetState{Remaining: agent.Budget{Tokens: agent.Unlimited, Turns: agent.Unlimited}, Estimate: agent.Spend{Tokens: 50_000, Turns: 10}}, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := fanoutCapFor(tc.b); got != tc.want {
				t.Fatalf("fanoutCapFor(%+v) = %d, want %d", tc.b, got, tc.want)
			}
		})
	}
}
