package lats

import (
	"strings"
	"testing"
)

func TestSearchSelectsBestValuePathAndRecordsReflection(t *testing.T) {
	nodes := []Node{
		{ID: "root", Kind: KindRoot, Thought: "find exposed secret"},
		{ID: "plan-a", ParentID: "root", Kind: KindReasoning, Thought: "trace service"},
		{ID: "act-a", ParentID: "plan-a", Kind: KindAction, Action: "query service"},
		{ID: "plan-b", ParentID: "root", Kind: KindReasoning, Thought: "inspect alternate"},
		{ID: "act-b", ParentID: "plan-b", Kind: KindAction, Action: "inspect cache"},
	}
	feedback := []Feedback{
		{ID: "f1", NodeID: "act-a", Outcome: OutcomeSuccess, Score: 0.9, Evidence: "answer found"},
		{ID: "f2", NodeID: "act-b", Outcome: OutcomeFailure, Score: 0.2, Evidence: "timeout"},
	}
	report, err := Search(DefaultConfig(), "find exposed secret", nodes, feedback)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != VerdictBestPathReady {
		t.Fatalf("status/verdict = %q/%q", report.Status, report.Verdict)
	}
	if report.BestNodeID != "act-a" || report.BestValue < 0.8 {
		t.Fatalf("best = %q %.4f", report.BestNodeID, report.BestValue)
	}
	wantPath := []string{"root", "plan-a", "act-a"}
	if strings.Join(report.BestPath, "/") != strings.Join(wantPath, "/") {
		t.Fatalf("best path = %v", report.BestPath)
	}
	if len(report.Evaluations) != 2 || report.Evaluations[0].NodeID != "act-a" {
		t.Fatalf("evaluations = %+v", report.Evaluations)
	}
	if report.Evaluations[0].Reflection != "keep: answer found" {
		t.Fatalf("reflection = %q", report.Evaluations[0].Reflection)
	}
	if !hasSignal(report.Signals, "best_path_ready") || !hasSignal(report.Signals, "failure_observed") {
		t.Fatalf("signals = %v", report.Signals)
	}
}

func TestSearchBackpropagatesDiscountAndNeedsMoreFeedback(t *testing.T) {
	nodes := []Node{
		{ID: "root", Kind: KindRoot, Thought: "task"},
		{ID: "step", ParentID: "root", Kind: KindReasoning, Thought: "plan"},
		{ID: "finish", ParentID: "step", Kind: KindAction, Action: "check"},
	}
	feedback := []Feedback{{ID: "f1", NodeID: "finish", Outcome: OutcomeFailure, Score: 0.4, Evidence: "blocked"}}
	report, err := Search(DefaultConfig(), "task", nodes, feedback)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if report.Verdict != VerdictNeedsFeedback {
		t.Fatalf("verdict = %q", report.Verdict)
	}
	values := map[string]float64{}
	for _, visit := range report.Visits {
		values[visit.NodeID] = visit.Value
	}
	if values["finish"] != 0.4 || values["step"] != 0.36 || values["root"] != 0.324 {
		t.Fatalf("values = %+v", values)
	}
	if len(report.Evaluations) != 1 || report.Evaluations[0].Reflection != "retry safely: blocked" {
		t.Fatalf("evaluations = %+v", report.Evaluations)
	}
	if len(report.Backpropagation) != 3 {
		t.Fatalf("backpropagation = %+v", report.Backpropagation)
	}
}

func TestSearchWithoutFeedbackIsInsufficient(t *testing.T) {
	nodes := []Node{
		{ID: "root", Kind: KindRoot, Thought: "task"},
		{ID: "act", ParentID: "root", Kind: KindAction, Action: "observe"},
	}
	report, err := Search(DefaultConfig(), "task", nodes, nil)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if report.Verdict != VerdictInsufficient || !hasSignal(report.Signals, "no_environment_feedback") {
		t.Fatalf("verdict/signals = %q/%v", report.Verdict, report.Signals)
	}
	if report.BestNodeID != "" || report.BestValue != 0 {
		t.Fatalf("best = %q %.4f", report.BestNodeID, report.BestValue)
	}
}

func TestSearchRejectsMalformedInput(t *testing.T) {
	cases := map[string]struct {
		nodes    []Node
		feedback []Feedback
	}{
		"cycle": {
			nodes: []Node{
				{ID: "root", Kind: KindRoot, Thought: "task"},
				{ID: "a", ParentID: "root", Kind: KindReasoning, Thought: "a"},
				{ID: "b", ParentID: "a", Kind: KindAction, Action: "b"},
				{ID: "a2", ParentID: "b", Kind: KindReflection, Reflection: "a"},
			},
		},
		"unknown parent": {
			nodes: []Node{
				{ID: "root", Kind: KindRoot, Thought: "task"},
				{ID: "a", ParentID: "missing", Kind: KindAction, Action: "a"},
			},
		},
		"unknown feedback target": {
			nodes: []Node{
				{ID: "root", Kind: KindRoot, Thought: "task"},
				{ID: "a", ParentID: "root", Kind: KindAction, Action: "a"},
			},
			feedback: []Feedback{{ID: "f1", NodeID: "missing", Outcome: OutcomeSuccess, Score: 1, Evidence: "ok"}},
		},
		"empty evidence": {
			nodes: []Node{
				{ID: "root", Kind: KindRoot, Thought: "task"},
				{ID: "a", ParentID: "root", Kind: KindAction, Action: "a"},
			},
			feedback: []Feedback{{ID: "f1", NodeID: "a", Outcome: OutcomeSuccess, Score: 1}},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Search(DefaultConfig(), "task", tc.nodes, tc.feedback); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func hasSignal(signals []string, want string) bool {
	for _, signal := range signals {
		if signal == want {
			return true
		}
	}
	return false
}
