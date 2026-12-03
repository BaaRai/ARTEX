package agent

import (
	"context"
	"testing"
)

// Pure: CategoryForAgentKey maps built-in agent keys to their step category —
// only roles that act directly on the target are offensive; everything else
// (planners, orchestrators, unknown keys) stays routine by default.
func TestCategoryForAgentKey(t *testing.T) {
	cases := []struct {
		key  string
		want StepCategory
	}{
		{"worker", StepOffensive},
		{"pentest", StepOffensive},
		{"goals", StepRoutine},
		{"planner", StepRoutine},
		{"mainagent", StepRoutine},
		{"auto", StepRoutine},
		{"main", StepRoutine},
		{"", StepRoutine},
		{"custom-attack-agent", StepRoutine},
	}
	for _, tc := range cases {
		if got := CategoryForAgentKey(tc.key); got != tc.want {
			t.Errorf("CategoryForAgentKey(%q) = %q, want %q", tc.key, got, tc.want)
		}
	}
}

// Pure: a context with no step category defaults to routine (conservative:
// never escalate a routine step onto the most expensive model).
func TestStepCategoryFromDefaultsToRoutine(t *testing.T) {
	if got := StepCategoryFrom(context.Background()); got != StepRoutine {
		t.Fatalf("StepCategoryFrom(background) = %q, want %q", got, StepRoutine)
	}
}

// Pure: WithStepCategory stores the category for StepCategoryFrom; a second
// call overrides, and an empty stored value falls back to routine.
func TestWithStepCategoryOverrides(t *testing.T) {
	ctx := WithStepCategory(context.Background(), StepRoutine)
	ctx = WithStepCategory(ctx, StepOffensive)
	if got := StepCategoryFrom(ctx); got != StepOffensive {
		t.Fatalf("after override = %q, want %q", got, StepOffensive)
	}

	empty := WithStepCategory(context.Background(), StepCategory(""))
	if got := StepCategoryFrom(empty); got != StepRoutine {
		t.Fatalf("empty stored value = %q, want %q", got, StepRoutine)
	}
}
