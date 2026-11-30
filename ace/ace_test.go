package ace

import "testing"

func samplePlaybook() []Bullet {
	return []Bullet{
		{ID: "b-strategy", Section: SectionStrategy, Text: "Check the evidence before answering.", Confidence: 0.7, Source: "seed"},
		{ID: "b-evidence", Section: SectionEvidence, Text: "Quote the observed response body.", Confidence: 0.6, Source: "seed"},
		{ID: "b-pitfall", Section: SectionPitfall, Text: "Do not guess missing identifiers.", Confidence: 0.5, Source: "seed"},
	}
}

func sampleFeedback() []Feedback {
	return []Feedback{
		{ID: "f-helpful", BulletID: "b-strategy", Signal: SignalHelpful, Detail: "evidence check succeeded", Score: 0.8},
		{ID: "f-harmful", BulletID: "b-pitfall", Signal: SignalHarmful, Detail: "guessed identifier failed", Score: 0.6},
		{ID: "f-neutral", BulletID: "b-evidence", Signal: SignalNeutral, Detail: "quoted body was inspected", Score: 0.4},
		{ID: "f-new-helpful", Signal: SignalHelpful, Detail: "Always cite the exact evidence item.", Score: 0.9},
		{ID: "f-new-harmful", Signal: SignalHarmful, Detail: "Avoid rewriting the whole playbook.", Score: 0.7},
	}
}

func TestEvolvePreservesAndIncrementallyUpdatesPlaybook(t *testing.T) {
	report, err := Evolve(DefaultConfig(), "security triage", samplePlaybook(), sampleFeedback())
	if err != nil {
		t.Fatalf("Evolve returned error: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != VerdictPlaybook {
		t.Fatalf("status/verdict = %s/%s", report.Status, report.Verdict)
	}
	if report.PreservedCount != 3 || report.UpdatedCount != 3 || report.AddedCount != 2 {
		t.Fatalf("counts = %d/%d/%d", report.PreservedCount, report.UpdatedCount, report.AddedCount)
	}
	byID := make(map[string]Bullet)
	for _, item := range report.Bullets {
		byID[item.ID] = item
	}
	for _, id := range []string{"b-strategy", "b-evidence", "b-pitfall"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("original bullet %s was dropped", id)
		}
	}
	if byID["b-strategy"].Confidence <= 0.7 || byID["b-pitfall"].Confidence >= 0.5 {
		t.Fatalf("confidence not updated: strategy=%.2f pitfall=%.2f", byID["b-strategy"].Confidence, byID["b-pitfall"].Confidence)
	}
	if byID["ace-generated-f-new-harmful"].Section != SectionPitfall {
		t.Fatalf("harmful generated bullet section = %s", byID["ace-generated-f-new-harmful"].Section)
	}
	for _, section := range []string{"[strategy]", "[evidence]", "[pitfall]"} {
		if !contains(report.CompiledPlaybook, section) {
			t.Fatalf("compiled playbook lacks %s", section)
		}
	}
	if !contains(report.CompiledPlaybook, "Preserve all stored bullets") {
		t.Fatalf("compiled playbook lacks preservation note: %s", report.CompiledPlaybook)
	}
}

func TestEvolveWithoutFeedbackKeepsPlaybook(t *testing.T) {
	report, err := Evolve(DefaultConfig(), "security triage", samplePlaybook(), nil)
	if err != nil {
		t.Fatalf("Evolve returned error: %v", err)
	}
	if report.Verdict != VerdictNoFeedback || report.AddedCount != 0 || len(report.Bullets) != 3 {
		t.Fatalf("verdict=%s added=%d bullets=%d", report.Verdict, report.AddedCount, len(report.Bullets))
	}
}

func TestEvolveRejectsMalformedInput(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxGenerated = 65
	if _, err := Evolve(cfg, "task", samplePlaybook(), sampleFeedback()); err == nil {
		t.Fatal("expected config error")
	}
	if _, err := Evolve(DefaultConfig(), " ", samplePlaybook(), sampleFeedback()); err == nil {
		t.Fatal("expected task error")
	}
	feedback := sampleFeedback()
	feedback[0].Signal = "unknown"
	if _, err := Evolve(DefaultConfig(), "task", samplePlaybook(), feedback); err == nil {
		t.Fatal("expected signal error")
	}
	feedback = sampleFeedback()
	feedback[0].BulletID = "missing"
	if _, err := Evolve(DefaultConfig(), "task", samplePlaybook(), feedback); err == nil {
		t.Fatal("expected unknown bullet error")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(haystack, needle string) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
