package selfop

import (
	"strings"
	"testing"
)

func testInstance(id, failure string, score float64, success bool) Instance {
	return Instance{
		InstanceID: id, TaskID: "task-" + id, VersionID: "v1", Artifact: "skill",
		Success: success, Score: score, FailureKind: failure, Evaluator: "trace for " + id,
	}
}

func TestAnalyzeCommitsConsensusGradients(t *testing.T) {
	instances := []Instance{
		testInstance("i1", "tool", 0.4, false),
		testInstance("i2", "tool", 0.3, false),
		testInstance("i3", "tool", 0.5, false),
	}
	report, err := Analyze(DefaultConfig(), nil, instances, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "commit" || len(report.Candidates) != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Candidates[0].Status != "commit" || report.Candidates[0].Support != 3 {
		t.Fatalf("candidate = %+v", report.Candidates[0])
	}
	if !strings.Contains(strings.Join(report.Signals, ","), "consensus_reached") {
		t.Fatalf("signals = %v", report.Signals)
	}
}

func TestAnalyzeWatchesWithoutConsensus(t *testing.T) {
	instances := []Instance{
		testInstance("i1", "tool", 0.4, false),
		testInstance("i2", "format", 0.4, false),
		testInstance("i3", "recon", 0.4, false),
	}
	report, err := Analyze(DefaultConfig(), nil, instances, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "watch" || len(report.Candidates) != 3 {
		t.Fatalf("report = %+v", report)
	}
	for _, candidate := range report.Candidates {
		if candidate.Status != "watch" {
			t.Fatalf("candidate = %+v", candidate)
		}
	}
}

func TestAnalyzeDetectsConvergence(t *testing.T) {
	instances := []Instance{
		testInstance("i1", "tool", 0.4, false),
		testInstance("i2", "tool", 0.4, false),
		testInstance("i3", "tool", 0.9, true),
		testInstance("i4", "tool", 0.95, true),
	}
	report, err := Analyze(DefaultConfig(), nil, instances, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Converged || report.Verdict != "converged" || report.StopAt != "i4" {
		t.Fatalf("report = %+v", report)
	}
}

func TestAnalyzeInsufficientData(t *testing.T) {
	instances := []Instance{testInstance("i1", "tool", 0.4, false)}
	report, err := Analyze(DefaultConfig(), nil, instances, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "insufficient_data" || report.Instances != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestAnalyzeValidatesInput(t *testing.T) {
	version := ContextVersion{VersionID: "v1", Artifact: "invalid"}
	if _, err := Analyze(DefaultConfig(), []ContextVersion{version}, nil, nil); err == nil {
		t.Fatal("expected invalid artifact error")
	}
	instance := testInstance("i1", "tool", 0.4, false)
	instance.Score = 2
	if _, err := Analyze(DefaultConfig(), nil, []Instance{instance}, nil); err == nil {
		t.Fatal("expected score range error")
	}
}

func TestDeriveRoutesFailureKinds(t *testing.T) {
	gradients, err := Derive(testInstance("i1", "injection", 0.2, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(gradients) != 1 || gradients[0].Artifact != "instructions" || gradients[0].Target != "scope_boundary" {
		t.Fatalf("gradients = %+v", gradients)
	}
	gradients, err = Derive(testInstance("i2", "format", 0.2, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(gradients) != 1 || gradients[0].Direction != "rephrase" {
		t.Fatalf("gradients = %+v", gradients)
	}
}
