package agent

import (
	"strings"
	"testing"
)

// TestWrapupAllowsAndPromptsFindingTriage is #9: a finding first reported
// during budget wrap-up must still be triageable. report_finding leaves a
// finding at pending, which the worker system prompt itself calls "invisible to
// every downstream process that reads triage status (lesson extraction, retest
// eligibility, reporting)". So the wrap-up gates must allow set_finding_status
// and every wrap-up prompt that asks for report_finding must also ask for the
// follow-up triage — otherwise a wrap-up finding is stuck pending forever.
func TestWrapupAllowsAndPromptsFindingTriage(t *testing.T) {
	// Gate: set_finding_status is a write-back/finalization, not a probe, so it
	// stays allowed once the budget is exhausted.
	if BudgetWrapupBlocks("set_finding_status") {
		t.Error("worker wrap-up gate blocks set_finding_status; a wrap-up finding could never be triaged")
	}
	if PlannerBudgetExhaustedBlocks("set_finding_status") {
		t.Error("planner budget-exhausted gate blocks set_finding_status")
	}
	// Positive twins: a probe is still blocked and the existing write-backs stay
	// allowed, so the change did not simply open the gate.
	if !BudgetWrapupBlocks("Bash") {
		t.Error("worker wrap-up must still block Bash")
	}
	if BudgetWrapupBlocks("report_finding") {
		t.Error("worker wrap-up must still allow report_finding")
	}
	if !PlannerBudgetExhaustedBlocks("add_intent") {
		t.Error("planner budget-exhausted gate must still block add_intent")
	}
	if PlannerBudgetExhaustedBlocks("prove_goal") {
		t.Error("planner budget-exhausted gate must still allow prove_goal")
	}

	// Prompt: every wrap-up prompt that tells the agent to report_finding must
	// also tell it to set_finding_status. The report_finding guard keeps the
	// set_finding_status assertion from being vacuous on an unrelated prompt.
	for name, prompt := range map[string]string{
		"settleWrapUpPrompt":  settleWrapUpPrompt,
		"WorkerBudgetWrapup":  WorkerBudgetWrapup,
		"PlannerBudgetWrapup": PlannerBudgetWrapup,
	} {
		if !strings.Contains(prompt, "report_finding") {
			t.Fatalf("%s no longer mentions report_finding; the triage assertion would be vacuous", name)
		}
		if !strings.Contains(prompt, "set_finding_status") {
			t.Errorf("%s asks for report_finding but never set_finding_status, so a wrap-up finding stays pending:\n%s", name, prompt)
		}
	}
}
