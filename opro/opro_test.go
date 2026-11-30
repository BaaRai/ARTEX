package opro

import (
	"strings"
	"testing"
)

func TestOptimizeBuildsPromptAndProposalsFromScoredHistory(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MinGain = 0.05
	candidates := []Candidate{
		{ID: "a", Round: 1, Text: "Always cite evidence", Score: 0.60},
		{ID: "b", Round: 1, Text: "Prefer verified conclusions", Score: 0.72},
		{ID: "c", Round: 2, Text: "State evidence and confidence", Score: 0.85},
	}
	report, err := Optimize(cfg, "Write a triage instruction", "improve precision", []string{"cite evidence"}, candidates)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusShadow {
		t.Fatalf("status = %q, want %q", report.Status, StatusShadow)
	}
	if report.Verdict != VerdictProposalReady {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictProposalReady)
	}
	if report.BestCandidateID != "c" || report.BestScore != 0.85 {
		t.Fatalf("best = %q/%.4f, want c/0.8500", report.BestCandidateID, report.BestScore)
	}
	if len(report.Candidates) != 3 || report.Candidates[0].ID != "c" {
		t.Fatalf("candidates not sorted best first: %+v", report.Candidates)
	}
	if !strings.Contains(report.Prompt, "id=c") || !strings.Contains(report.Prompt, "cite evidence") {
		t.Fatalf("prompt missing task or scored history: %q", report.Prompt)
	}
	if len(report.Proposals) != 2 {
		t.Fatalf("proposals = %d, want 2", len(report.Proposals))
	}
	if report.Proposals[0].ParentID != "c" {
		t.Fatalf("top proposal parent = %q, want c", report.Proposals[0].ParentID)
	}
	if !strings.Contains(report.Proposals[0].Text, "Respect constraints") {
		t.Fatalf("proposal text missing constraint: %q", report.Proposals[0].Text)
	}
}

func TestOptimizeMarksStalledWhenGainBelowMinGain(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MinGain = 0.10
	candidates := []Candidate{
		{ID: "a", Round: 1, Text: "First instruction", Score: 0.80},
		{ID: "b", Round: 2, Text: "Second instruction", Score: 0.81},
	}
	report, err := Optimize(cfg, "Refine the instruction", "", nil, candidates)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != VerdictStalled {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictStalled)
	}
	if len(report.Proposals) != 0 {
		t.Fatalf("stalled report should not propose: %+v", report.Proposals)
	}
	if report.LastGain != 0.01 {
		t.Fatalf("last_gain = %.4f, want 0.0100", report.LastGain)
	}
}

func TestOptimizeWithoutCandidatesIsInsufficient(t *testing.T) {
	report, err := Optimize(DefaultConfig(), "Write a concise triage instruction", "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictInsufficient)
	}
	if report.BestCandidateID != "" || len(report.Proposals) != 0 {
		t.Fatalf("unexpected best/proposals: %+v", report)
	}
	if !strings.Contains(report.Prompt, "Write a concise triage instruction") {
		t.Fatalf("prompt missing task: %q", report.Prompt)
	}
}

func TestOptimizeRejectsMalformedInput(t *testing.T) {
	badConfig := DefaultConfig()
	badConfig.TopK = 0
	if _, err := Optimize(badConfig, "task", "", nil, nil); err == nil {
		t.Fatal("expected invalid config error")
	}
	if _, err := Optimize(DefaultConfig(), "", "", nil, nil); err == nil {
		t.Fatal("expected missing task error")
	}
	duplicates := []Candidate{
		{ID: "a", Round: 1, Text: "first", Score: 0.5},
		{ID: "a", Round: 2, Text: "second", Score: 0.7},
	}
	if _, err := Optimize(DefaultConfig(), "task", "", nil, duplicates); err == nil {
		t.Fatal("expected duplicate id error")
	}
	badScore := []Candidate{{ID: "a", Round: 1, Text: "first", Score: 1.2}}
	if _, err := Optimize(DefaultConfig(), "task", "", nil, badScore); err == nil {
		t.Fatal("expected score range error")
	}
}
