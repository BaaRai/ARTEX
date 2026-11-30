package promptbreeder

import (
	"strings"
	"testing"
)

func TestBreedEvolvesTaskAndMutationPrompts(t *testing.T) {
	cfg := DefaultConfig()
	individuals := []Individual{
		{ID: "task-a", Kind: KindTask, Text: "Answer with one sentence", Score: 0.70, Generation: 1},
		{ID: "task-b", Kind: KindTask, Text: "Cite evidence before answering", Score: 0.82, Generation: 2},
		{ID: "mut-a", Kind: KindMutation, Text: "Add one concrete constraint", Score: 0.60, Generation: 1},
		{ID: "mut-b", Kind: KindMutation, Text: "Refine using observed failures", Score: 0.75, Generation: 2},
	}
	report, err := Breed(cfg, "Classify the report", "maximize precision", individuals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != StatusShadow {
		t.Fatalf("status = %q, want %q", report.Status, StatusShadow)
	}
	if report.Verdict != VerdictOffspringReady {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictOffspringReady)
	}
	if report.BestTaskID != "task-b" || report.BestMutationID != "mut-b" {
		t.Fatalf("best = %q/%q, want task-b/mut-b", report.BestTaskID, report.BestMutationID)
	}
	if !strings.Contains(report.BreedingPrompt, "Best mutation prompt: id=mut-b") {
		t.Fatalf("breeding prompt missing mutation self-reference: %q", report.BreedingPrompt)
	}
	if len(report.Offspring) != 8 {
		t.Fatalf("offspring = %d, want 8", len(report.Offspring))
	}
	taskOffspring := 0
	mutationOffspring := 0
	for _, child := range report.Offspring {
		if child.Kind == KindTask {
			taskOffspring++
			if !ValidOperator(child.Operator) {
				t.Fatalf("unsupported operator %q", child.Operator)
			}
		}
		if child.Kind == KindMutation {
			mutationOffspring++
			if !strings.Contains(child.Text, "Next target task") {
				t.Fatalf("mutation offspring missing target: %q", child.Text)
			}
		}
	}
	if taskOffspring != 4 || mutationOffspring != 4 {
		t.Fatalf("task/mutation offspring = %d/%d, want 4/4", taskOffspring, mutationOffspring)
	}
}

func TestBreedStallsWhenBothGainsBelowMinGain(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MinGain = 0.10
	individuals := []Individual{
		{ID: "task-a", Kind: KindTask, Text: "First task prompt", Score: 0.80, Generation: 1},
		{ID: "task-b", Kind: KindTask, Text: "Second task prompt", Score: 0.81, Generation: 2},
		{ID: "mut-a", Kind: KindMutation, Text: "First mutation prompt", Score: 0.70, Generation: 1},
		{ID: "mut-b", Kind: KindMutation, Text: "Second mutation prompt", Score: 0.71, Generation: 2},
	}
	report, err := Breed(cfg, "Classify the report", "", individuals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != VerdictStalled {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictStalled)
	}
	if len(report.Offspring) != 0 {
		t.Fatalf("stalled report should not breed: %+v", report.Offspring)
	}
}

func TestBreedWithoutBothPopulationsIsInsufficient(t *testing.T) {
	individuals := []Individual{
		{ID: "task-a", Kind: KindTask, Text: "Only a task prompt", Score: 0.80, Generation: 1},
	}
	report, err := Breed(DefaultConfig(), "Classify the report", "", individuals)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictInsufficient)
	}
	if len(report.Offspring) != 0 || report.BestMutationID != "" {
		t.Fatalf("unexpected offspring/best mutation: %+v", report)
	}
}

func TestBreedRejectsMalformedInput(t *testing.T) {
	badConfig := DefaultConfig()
	badConfig.Elites = 0
	if _, err := Breed(badConfig, "task", "", nil); err == nil {
		t.Fatal("expected invalid config error")
	}
	if _, err := Breed(DefaultConfig(), "", "", nil); err == nil {
		t.Fatal("expected missing task error")
	}
	invalidKind := []Individual{{ID: "a", Kind: "unknown", Text: "text", Score: 0.5, Generation: 1}}
	if _, err := Breed(DefaultConfig(), "task", "", invalidKind); err == nil {
		t.Fatal("expected invalid kind error")
	}
	duplicates := []Individual{
		{ID: "a", Kind: KindTask, Text: "first", Score: 0.5, Generation: 1},
		{ID: "a", Kind: KindMutation, Text: "second", Score: 0.7, Generation: 1},
	}
	if _, err := Breed(DefaultConfig(), "task", "", duplicates); err == nil {
		t.Fatal("expected duplicate id error")
	}
	badScore := []Individual{{ID: "a", Kind: KindTask, Text: "first", Score: 1.2, Generation: 1}}
	if _, err := Breed(DefaultConfig(), "task", "", badScore); err == nil {
		t.Fatal("expected score range error")
	}
}
