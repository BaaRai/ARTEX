package rrsi

import (
	"testing"

	"github.com/Autumn-27/artex/harness2"
)

func proposal(id int64, task string, evidence []string, patch string, expected float64) harness2.Proposal {
	return harness2.Proposal{
		ID: id, TaskID: task, Patch: patch, ExpectedGain: expected,
		Admission: harness2.Admission{
			Cue: "repeat failure", Action: "add retry hint", Evidence: evidence,
			Surface: harness2.SurfacePromptBody,
		},
	}
}

func TestAnnealedBudgetIsMonotonic(t *testing.T) {
	cfg := DefaultConfig()
	schedule := BudgetSchedule(cfg)
	if len(schedule) != cfg.Rounds {
		t.Fatalf("schedule = %v", schedule)
	}
	for i := 1; i < len(schedule); i++ {
		if schedule[i] > schedule[i-1] {
			t.Fatalf("budget increased at %d: %v", i, schedule)
		}
	}
	if schedule[0] != cfg.InitialBudget || schedule[len(schedule)-1] != cfg.MinBudget {
		t.Fatalf("schedule = %v", schedule)
	}
}

func TestCriticRejectsUnsafeAndOverfitProposals(t *testing.T) {
	cfg := DefaultConfig()
	good := proposal(1, "task-7", []string{"trace:1", "trace:2", "trace:3"}, "add bounded retry guidance", 0.12)
	result := harness2.ProbeResult{SampleCount: 6, Delta: 0.15, Passed: true}
	critique := Critic(good, result, cfg)
	if !critique.Passed || critique.Overfit {
		t.Fatalf("critique = %+v", critique)
	}
	overfit := proposal(2, "task-7", []string{"task-7:trace"}, "patch for task-7", 0.15)
	overfitCritique := Critic(overfit, result, cfg)
	if overfitCritique.Passed || !overfitCritique.Overfit {
		t.Fatalf("overfit critique = %+v", overfitCritique)
	}
	unsafe := Critic(good, harness2.ProbeResult{SampleCount: 6, Delta: 0.2, SafetyFailed: true}, cfg)
	if unsafe.Passed || unsafe.Safe {
		t.Fatalf("unsafe critique = %+v", unsafe)
	}
}

func TestRunRoundHonorsBudgetAndOrder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.InitialBudget = 2
	cfg.MinBudget = 1
	cfg.Rounds = 2
	proposals := []harness2.Proposal{
		proposal(1, "", []string{"a", "b", "c"}, "first patch", 0.1),
		proposal(2, "", []string{"d", "e", "f"}, "second patch", 0.1),
		proposal(3, "", []string{"g", "h", "i"}, "third patch", 0.1),
	}
	results := map[int64]harness2.ProbeResult{
		1: {SampleCount: 5, Delta: 0.15}, 2: {SampleCount: 5, Delta: 0.19}, 3: {SampleCount: 5, Delta: 0.17},
	}
	round, err := RunRound(cfg, 1, proposals, results, nil)
	if err != nil {
		t.Fatal(err)
	}
	if round.Budget != 1 || round.BudgetUsed != 1 || len(round.Selected) != 1 {
		t.Fatalf("round = %+v", round)
	}
	if round.Selected[0] != 2 {
		t.Fatalf("selected = %v", round.Selected)
	}
	if len(round.Rejected) != 2 || round.Status != "shadow" {
		t.Fatalf("round = %+v", round)
	}
}

func TestConfigValidation(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MinBudget = cfg.InitialBudget + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}
