package textgrad

import (
	"strings"
	"testing"
)

func testConfig() Config {
	return Config{MaxDepth: 3, Decay: 0.5, MinStrength: 0.1, MaxPatches: 10}
}

func TestBackpropagateWalksDependencies(t *testing.T) {
	variables := []Variable{
		{VariableID: "policy", Kind: KindPrompt, Value: "stay in scope"},
		{VariableID: "planner", Kind: KindSkill, Value: "choose tool", DependsOn: []string{"policy"}},
		{VariableID: "executor", Kind: KindToolDescription, Value: "run scan", DependsOn: []string{"planner"}},
	}
	feedbacks := []Feedback{{FeedbackID: "f1", Target: "executor", Signal: SignalNegative,
		Severity: 1, Critique: "missing auth check", Evidence: "trace-1"}}
	report, err := Backpropagate(testConfig(), variables, feedbacks)
	if err != nil {
		t.Fatalf("backpropagate: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != "gradient_ready" {
		t.Fatalf("unexpected report: %+v", report)
	}
	if len(report.Gradients) != 3 || len(report.Patches) != 3 {
		t.Fatalf("unexpected gradients/patches: %+v", report)
	}
	if report.Gradients[0].VariableID != "executor" || report.Gradients[0].Strength != 1 {
		t.Fatalf("unexpected first gradient: %+v", report.Gradients[0])
	}
	if report.Gradients[1].VariableID != "planner" || report.Gradients[1].Strength != 0.5 {
		t.Fatalf("unexpected second gradient: %+v", report.Gradients[1])
	}
	if report.Gradients[2].VariableID != "policy" || report.Gradients[2].Strength != 0.25 {
		t.Fatalf("unexpected third gradient: %+v", report.Gradients[2])
	}
	if !strings.Contains(report.Patches[0].After, "add_example") || report.Patches[0].Rationale != "trace-1" {
		t.Fatalf("unexpected patch: %+v", report.Patches[0])
	}
}

func TestBackpropagateHonorsOutputTargetDepthAndMinStrength(t *testing.T) {
	variables := []Variable{
		{VariableID: "a", Kind: KindContext, Value: "root context"},
		{VariableID: "b", Kind: KindPrompt, Value: "prompt", DependsOn: []string{"a"}},
		{VariableID: "c", Kind: KindSkill, Value: "skill", DependsOn: []string{"b"}},
		{VariableID: "d", Kind: KindSchema, Value: "schema", DependsOn: []string{"c"}},
	}
	cfg := Config{MaxDepth: 1, Decay: 0.5, MinStrength: 0.3, MaxPatches: 10}
	feedbacks := []Feedback{{FeedbackID: "f1", Target: OutputTarget, Signal: SignalNegative,
		Severity: 1, Critique: "format violates schema"}}
	report, err := Backpropagate(cfg, variables, feedbacks)
	if err != nil {
		t.Fatalf("backpropagate: %v", err)
	}
	if len(report.Gradients) != 2 || len(report.Patches) != 2 {
		t.Fatalf("unexpected gradients/patches: %+v", report)
	}
	if report.Gradients[0].VariableID != "d" || report.Gradients[1].VariableID != "c" {
		t.Fatalf("unexpected gradient order: %+v", report.Gradients)
	}
	foundDepthLimited := false
	for _, signal := range report.Signals {
		if signal == "depth_limited" {
			foundDepthLimited = true
		}
	}
	if !foundDepthLimited {
		t.Fatalf("missing depth_limited signal: %+v", report.Signals)
	}
}

func TestBackpropagateRejectsCyclesAndInvalidFeedback(t *testing.T) {
	cyclic := []Variable{
		{VariableID: "a", Kind: KindPrompt, Value: "a", DependsOn: []string{"b"}},
		{VariableID: "b", Kind: KindPrompt, Value: "b", DependsOn: []string{"a"}},
	}
	if _, err := Backpropagate(testConfig(), cyclic, nil); err == nil {
		t.Fatal("expected cycle error")
	}
	variables := []Variable{{VariableID: "a", Kind: KindPrompt, Value: "a"}}
	badFeedback := []Feedback{{FeedbackID: "f1", Target: "missing", Signal: SignalNegative,
		Severity: 1, Critique: "bad"}}
	if _, err := Backpropagate(testConfig(), variables, badFeedback); err == nil {
		t.Fatal("expected unknown target error")
	}
}
