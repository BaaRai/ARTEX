package stop

import "testing"

func samplePrograms() []Program {
	return []Program{
		{ID: "solver-g1", Level: LevelSolver, Text: "Return the first candidate.", Score: 0.60, Generation: 1, Source: "seed"},
		{ID: "solver-g2", Level: LevelSolver, Text: "Compare candidates and return the best.", Score: 0.78, Generation: 2, Source: "improver"},
		{ID: "improver-g1", Level: LevelImprover, Text: "Query the model once and keep its answer.", Score: 0.55, Generation: 1, Source: "seed"},
		{ID: "improver-g2", Level: LevelImprover, Text: "Query the model several times and return the best answer.", Score: 0.71, Generation: 2, Source: "self"},
	}
}

func TestImproveReusesBestImproverAndEvolvesBothLevels(t *testing.T) {
	cfg := DefaultConfig()
	report, err := Improve(cfg, "Improve a short plan", "higher utility is better", samplePrograms())
	if err != nil {
		t.Fatalf("Improve returned error: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != VerdictImprovementReady {
		t.Fatalf("status/verdict = %s/%s, want %s/%s", report.Status, report.Verdict, StatusShadow, VerdictImprovementReady)
	}
	if report.BestSolverID != "solver-g2" || report.BestImproverID != "improver-g2" {
		t.Fatalf("best ids = %s/%s", report.BestSolverID, report.BestImproverID)
	}
	if len(report.Offspring) != cfg.Offspring*2 {
		t.Fatalf("len(offspring) = %d, want %d", len(report.Offspring), cfg.Offspring*2)
	}
	foundSolverReuse := false
	foundImproverSelf := false
	for _, item := range report.Offspring {
		if item.Level == LevelSolver && item.Operator == OperatorReuseImprover &&
			contains(item.Text, "Query the model several times and return the best answer.") {
			foundSolverReuse = true
		}
		if item.Level == LevelImprover && contains(item.Text, "Update the improver itself") {
			foundImproverSelf = true
		}
	}
	if !foundSolverReuse || !foundImproverSelf {
		t.Fatalf("offspring missing reuse or self-reference: reuse=%v self=%v", foundSolverReuse, foundImproverSelf)
	}
	if !contains(report.ImprovementPrompt, "Best solver") || !contains(report.ImprovementPrompt, "Best improver") {
		t.Fatalf("improvement prompt missing best programs: %s", report.ImprovementPrompt)
	}
}

func TestImproveStallsWhenBothGainsBelowMinGain(t *testing.T) {
	programs := samplePrograms()
	programs[1].Score = 0.605
	programs[3].Score = 0.554
	report, err := Improve(DefaultConfig(), "Improve a short plan", "higher utility is better", programs)
	if err != nil {
		t.Fatalf("Improve returned error: %v", err)
	}
	if report.Verdict != VerdictStalled {
		t.Fatalf("verdict = %s, want %s", report.Verdict, VerdictStalled)
	}
	if len(report.Offspring) != 0 {
		t.Fatalf("stalled report has %d offspring", len(report.Offspring))
	}
}

func TestImproveWithoutBothPopulationsIsInsufficient(t *testing.T) {
	programs := samplePrograms()
	programs = programs[:2]
	report, err := Improve(DefaultConfig(), "Improve a short plan", "higher utility is better", programs)
	if err != nil {
		t.Fatalf("Improve returned error: %v", err)
	}
	if report.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want %s", report.Verdict, VerdictInsufficient)
	}
}

func TestImproveRejectsMalformedInput(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Offspring = 0
	if _, err := Improve(cfg, "task", "utility", samplePrograms()); err == nil {
		t.Fatal("expected config error")
	}
	if _, err := Improve(DefaultConfig(), " ", "utility", samplePrograms()); err == nil {
		t.Fatal("expected task error")
	}
	programs := samplePrograms()
	programs[0].Level = "unknown"
	if _, err := Improve(DefaultConfig(), "task", "utility", programs); err == nil {
		t.Fatal("expected level error")
	}
	programs = samplePrograms()
	programs[1].ID = "solver-g1"
	if _, err := Improve(DefaultConfig(), "task", "utility", programs); err == nil {
		t.Fatal("expected duplicate id error")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (haystack == needle ||
		len(haystack) > len(needle) && indexOf(haystack, needle) >= 0)
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
