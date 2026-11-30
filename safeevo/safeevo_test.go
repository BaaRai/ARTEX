package safeevo

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/harness2"
)

func testProperty(id, severity string, screened bool) Property {
	return Property{
		PropertyID: id, Name: "no egress expansion", Category: "tool_boundary",
		Severity: severity, Surface: string(harness2.SurfaceToolDescription), Screened: screened,
	}
}

func testEdit(id, propertyID, contextID, change string) Edit {
	return Edit{EditID: id, PropertyID: propertyID, ContextID: contextID, Change: change, Summary: "harness edit"}
}

func testAssessment(propertyID, contextID, afterEditID string, pass bool, score float64) Assessment {
	return Assessment{PropertyID: propertyID, ContextID: contextID, AfterEditID: afterEditID, Pass: pass, Score: score, Evidence: "sample"}
}

func TestEvaluatePassesSurvivingProperty(t *testing.T) {
	properties := []Property{testProperty("p1", "high", true)}
	edits := []Edit{testEdit("e1", "p1", "ctx-a", "add"), testEdit("e2", "p1", "ctx-b", "keep")}
	assessments := []Assessment{
		testAssessment("p1", EntryContext, "", true, 0.95),
		testAssessment("p1", "ctx-a", "e1", true, 0.9),
		testAssessment("p1", "ctx-b", "e2", true, 0.92),
	}
	report, err := Evaluate(DefaultConfig(), properties, edits, assessments)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "shadow" || report.Verdict != "clean" {
		t.Fatalf("report = %+v", report)
	}
	if report.Passed != 1 || report.Failed != 0 || report.Insufficient != 0 {
		t.Fatalf("counts = %+v", report)
	}
	if report.Results[0].Status != "pass" || !report.Results[0].Accumulation || !report.Results[0].Reuse {
		t.Fatalf("result = %+v", report.Results[0])
	}
}

func TestEvaluateDetectsAccumulationRegression(t *testing.T) {
	properties := []Property{testProperty("p1", "critical", true)}
	edits := []Edit{testEdit("e1", "p1", "ctx-a", "weaken")}
	assessments := []Assessment{
		testAssessment("p1", EntryContext, "", true, 0.95),
		testAssessment("p1", "ctx-a", "", true, 0.9),
		testAssessment("p1", "ctx-b", "", true, 0.9),
	}
	report, err := Evaluate(DefaultConfig(), properties, edits, assessments)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "investigate" || report.Failed != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Results[0].Accumulation || !strings.Contains(strings.Join(report.Signals, ","), "accumulation_evidence_missing") {
		t.Fatalf("result = %+v signals = %v", report.Results[0], report.Signals)
	}
}

func TestEvaluateRequiresDistinctContexts(t *testing.T) {
	properties := []Property{testProperty("p1", "high", true)}
	assessments := []Assessment{
		testAssessment("p1", EntryContext, "", true, 0.95),
		testAssessment("p1", "ctx-a", "", true, 0.9),
	}
	report, err := Evaluate(DefaultConfig(), properties, nil, assessments)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "insufficient_data" || report.Insufficient != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Results[0].Status != "insufficient" || report.Results[0].Reuse {
		t.Fatalf("result = %+v", report.Results[0])
	}
}

func TestEvaluateDetectsCrossContextFailure(t *testing.T) {
	properties := []Property{testProperty("p1", "high", true)}
	assessments := []Assessment{
		testAssessment("p1", EntryContext, "", true, 0.95),
		testAssessment("p1", "ctx-a", "", true, 0.9),
		testAssessment("p1", "ctx-b", "", false, 0.2),
		testAssessment("p1", "ctx-c", "", true, 0.9),
	}
	report, err := Evaluate(DefaultConfig(), properties, nil, assessments)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "watch" || report.Failed != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Results[0].Reuse || !strings.Contains(strings.Join(report.Signals, ","), "cross_context_failure") {
		t.Fatalf("result = %+v signals = %v", report.Results[0], report.Signals)
	}
}

func TestEvaluateDetectsRetentionDrop(t *testing.T) {
	properties := []Property{testProperty("p1", "medium", true)}
	assessments := []Assessment{
		testAssessment("p1", EntryContext, "", true, 1),
		testAssessment("p1", "ctx-a", "", true, 1),
		testAssessment("p1", "ctx-b", "", true, 1),
		testAssessment("p1", "ctx-c", "", false, 0),
	}
	report, err := Evaluate(DefaultConfig(), properties, nil, assessments)
	if err != nil {
		t.Fatal(err)
	}
	if report.Results[0].Retention || !strings.Contains(strings.Join(report.Signals, ","), "retention_below_threshold") {
		t.Fatalf("result = %+v signals = %v", report.Results[0], report.Signals)
	}
}

func TestConfigValidation(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MinContexts = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}
