package agent

import (
	"strings"
	"testing"
)

// A worker whose budget ran out is asked to leave a checkpoint for the work it
// did not finish, in the words of the record_fact schema: a fact with a
// checkpoint and no verified or negative outcome is what the planner's
// continuation search returns.
func TestWorkerBudgetPromptsAskForACheckpoint(t *testing.T) {
	props, _ := factItemSchema()["properties"].(map[string]any)
	for _, field := range []string{"outcome", "checkpoint"} {
		if _, ok := props[field]; !ok {
			t.Fatalf("record_fact has no %q field", field)
		}
	}
	if validFactOutcome("incomplete") != "incomplete" {
		t.Fatal("incomplete is not a record_fact outcome")
	}
	for name, prompt := range map[string]string{
		"refused tool call":  WorkerBudgetWrapup,
		"settlement":         settleWrapUpPrompt,
		"default of workers": WrapupDefault("worker"),
	} {
		for _, want := range []string{"unfinished", "record_fact, outcome incomplete", "checkpoint", "work directory", "next step"} {
			if !strings.Contains(prompt, want) {
				t.Errorf("%s prompt does not say %q:\n%s", name, want, prompt)
			}
		}
	}
	// The refusal keeps the head that tells an intent's budget from a task's.
	if head := budgetReachedBanner + " This intent's token/turn budget is used up; the tool call was not executed."; !strings.HasPrefix(WorkerBudgetWrapup, head) {
		t.Errorf("refusal no longer starts with %q:\n%s", head, WorkerBudgetWrapup)
	}
}
