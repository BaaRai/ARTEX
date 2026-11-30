package dspy

import "testing"

func sampleSignatures() []Signature {
	return []Signature{
		{ID: "classify", Name: "Route question", Inputs: []string{"question"}, Outputs: []string{"route"}, Instruction: "Choose a route."},
		{ID: "answer", Name: "Answer from context", Inputs: []string{"route", "context"}, Outputs: []string{"answer"}},
	}
}

func sampleModules() []Module {
	return []Module{
		{ID: "classify-low", SignatureID: "classify", Prompt: "Guess the route.", Score: 0.4},
		{ID: "classify-high", SignatureID: "classify", Prompt: "Classify the question into a route.", Score: 0.9, Source: "operator"},
		{ID: "answer-high", SignatureID: "answer", Prompt: "Answer using the supplied context.", Score: 0.8},
	}
}

func sampleExamples() []Example {
	return []Example{
		{ID: "ex-class-1", SignatureID: "classify", Input: "where is the key", Output: "infra", Score: 0.95},
		{ID: "ex-class-2", SignatureID: "classify", Input: "reset my password", Output: "iam", Score: 0.8},
		{ID: "ex-answer-1", SignatureID: "answer", Input: "infra: key in drawer", Output: "key in drawer", Score: 0.7},
		{ID: "ex-answer-low", SignatureID: "answer", Input: "infra: unknown", Output: "unknown", Score: 0.2},
	}
}

func TestCompileBuildsTypedPipelineAndBootstrapsDemonstrations(t *testing.T) {
	report, err := Compile(DefaultConfig(), "Route and answer", "exact match", sampleSignatures(), sampleModules(), sampleExamples())
	if err != nil {
		t.Fatalf("Compile returned error: %v", err)
	}
	if report.Status != StatusShadow || report.Verdict != VerdictCompiled {
		t.Fatalf("status/verdict = %s/%s", report.Status, report.Verdict)
	}
	if len(report.Selections) != 2 {
		t.Fatalf("len(selections) = %d, want 2", len(report.Selections))
	}
	if report.Selections[0].ModuleID != "classify-high" || report.Selections[1].ModuleID != "answer-high" {
		t.Fatalf("modules = %s/%s", report.Selections[0].ModuleID, report.Selections[1].ModuleID)
	}
	if len(report.Selections[0].Demonstrations) != 2 || len(report.Selections[1].Demonstrations) != 1 {
		t.Fatalf("demos = %d/%d", len(report.Selections[0].Demonstrations), len(report.Selections[1].Demonstrations))
	}
	if !contains(report.CompiledPrompt, "Inputs: question") || !contains(report.CompiledPrompt, "Outputs: answer") {
		t.Fatalf("compiled prompt lacks typed fields: %s", report.CompiledPrompt)
	}
	if !contains(report.CompiledPrompt, "Module: classify-high") {
		t.Fatalf("compiled prompt lacks selected module: %s", report.CompiledPrompt)
	}
}

func TestCompileReportsInsufficientExamples(t *testing.T) {
	examples := sampleExamples()
	examples[2].Score = 0.1
	report, err := Compile(DefaultConfig(), "Route and answer", "exact match", sampleSignatures(), sampleModules(), examples)
	if err != nil {
		t.Fatalf("Compile returned error: %v", err)
	}
	if report.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want %s", report.Verdict, VerdictInsufficient)
	}
}

func TestCompileRejectsUnknownReferences(t *testing.T) {
	modules := sampleModules()
	modules[0].SignatureID = "missing"
	if _, err := Compile(DefaultConfig(), "task", "metric", sampleSignatures(), modules, sampleExamples()); err == nil {
		t.Fatal("expected unknown signature error")
	}
	examples := sampleExamples()
	examples[0].SignatureID = "missing"
	if _, err := Compile(DefaultConfig(), "task", "metric", sampleSignatures(), sampleModules(), examples); err == nil {
		t.Fatal("expected unknown example signature error")
	}
}

func TestCompileRejectsMalformedInput(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Strategy = "unknown"
	if _, err := Compile(cfg, "task", "metric", sampleSignatures(), sampleModules(), sampleExamples()); err == nil {
		t.Fatal("expected strategy error")
	}
	if _, err := Compile(DefaultConfig(), " ", "metric", sampleSignatures(), sampleModules(), sampleExamples()); err == nil {
		t.Fatal("expected task error")
	}
	signatures := sampleSignatures()
	signatures[0].Inputs = nil
	if _, err := Compile(DefaultConfig(), "task", "metric", signatures, sampleModules(), sampleExamples()); err == nil {
		t.Fatal("expected signature fields error")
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
