package anchorgui

import (
	"strings"
	"testing"
)

func TestAnalyzeKeepsVisualEvidenceOnlyForMismatch(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WindowSize = 2
	episode := Episode{ID: "ep-1", Task: "open settings", Steps: []Step{
		{ID: "s1", Expected: "home screen", Observed: "home screen"},
		{ID: "s2", Expected: "settings panel", Observed: "login screen", Screenshot: "shot://s2.png"},
	}}
	report, err := Analyze(cfg, episode, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.IntraTrial) != 2 {
		t.Fatalf("window = %d, want 2", len(report.IntraTrial))
	}
	if report.IntraTrial[0].Signal != SignalMatch || report.IntraTrial[0].EvidenceRef != "" {
		t.Fatalf("match anchor = %+v, want compressed without evidence", report.IntraTrial[0])
	}
	if report.IntraTrial[1].Signal != SignalMismatch || report.IntraTrial[1].EvidenceRef != "shot://s2.png" {
		t.Fatalf("mismatch anchor = %+v, want preserved screenshot", report.IntraTrial[1])
	}
	if report.EvidenceCount != 1 || report.CompressedCount != 1 {
		t.Fatalf("evidence=%d compressed=%d", report.EvidenceCount, report.CompressedCount)
	}
	if report.Verdict != VerdictCorrectionReady || len(report.FocusedSteps) != 1 || report.FocusedSteps[0] != "s2" {
		t.Fatalf("report verdict/focus = %s/%v", report.Verdict, report.FocusedSteps)
	}
	if !strings.Contains(report.Context, "evidence=shot://s2.png") {
		t.Fatalf("context missing visual evidence: %q", report.Context)
	}
}

func TestAnalyzeDistillsStrategyFromMismatch(t *testing.T) {
	cfg := DefaultConfig()
	episode := Episode{ID: "ep-2", Task: "checkout", Steps: []Step{
		{ID: "s1", Expected: "cart review", Observed: "empty cart", Screenshot: "shot://cart.png"},
	}}
	strategies := []Strategy{{
		ID:              "prior",
		TaskPattern:     "checkout",
		Rule:            "Verify the cart before proceeding.",
		EvidenceStepIDs: []string{"s1"},
		Confidence:      0.5,
	}}
	report, err := Analyze(cfg, episode, strategies)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.CrossTrial) < 2 {
		t.Fatalf("cross-trial strategies = %d, want prior plus candidate", len(report.CrossTrial))
	}
	if report.CrossTrial[0].ID != "prior" || report.CrossTrial[0].Confidence <= 0.5 {
		t.Fatalf("prior strategy not reinforced: %+v", report.CrossTrial[0])
	}
	if report.CrossTrial[1].ID != "candidate-ep-2-s1" || report.CrossTrial[1].EvidenceStepIDs[0] != "s1" {
		t.Fatalf("candidate strategy = %+v", report.CrossTrial[1])
	}
}

func TestAnalyzeSlidingWindowBoundsContext(t *testing.T) {
	cfg := DefaultConfig()
	cfg.WindowSize = 2
	episode := Episode{ID: "ep-3", Task: "navigate", Steps: []Step{
		{ID: "s1", Expected: "a b", Observed: "a b"},
		{ID: "s2", Expected: "c d", Observed: "c d"},
		{ID: "s3", Expected: "e f", Observed: "x y"},
	}}
	report, err := Analyze(cfg, episode, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.IntraTrial) != 2 || report.IntraTrial[0].StepID != "s2" || report.IntraTrial[1].StepID != "s3" {
		t.Fatalf("window = %+v, want last two steps", report.IntraTrial)
	}
}

func TestAnalyzeRejectsMalformedInput(t *testing.T) {
	cfg := DefaultConfig()
	if _, err := Analyze(cfg, Episode{ID: "ep-4", Task: "task"}, nil); err == nil {
		t.Fatal("expected error for missing steps")
	}
	episode := Episode{ID: "ep-5", Task: "task", Steps: []Step{{ID: "s1", Expected: "a", Observed: "b"}}}
	bad := Config{MinMismatchScore: 2}
	if _, err := Analyze(bad, episode, nil); err == nil {
		t.Fatal("expected error for invalid mismatch score")
	}
}
