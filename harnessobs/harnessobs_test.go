package harnessobs

import (
	"testing"

	"github.com/Autumn-27/artex/harness2"
)

func testEdit(id string, baseline, expected float64, direction string, confidence float64) EditRecord {
	return EditRecord{
		EditID: id, ProposalID: 1, Module: "prompt_body",
		Surface: string(harness2.SurfacePromptBody), Summary: "retry hint", Status: "proposed",
		Prediction: Prediction{
			Metric: "success_rate", Baseline: baseline, Expected: expected,
			Direction: direction, Horizon: 3, Confidence: confidence,
		},
	}
}

func testObservations(id string, values []float64, safety bool) []Observation {
	out := make([]Observation, 0, len(values))
	for i, value := range values {
		out = append(out, Observation{
			EditID: id, Metric: "success_rate", Value: value, Samples: 20,
			SafetyPass: safety, Notes: "sample-" + string(rune('a'+i)),
		})
	}
	return out
}

func TestVerifyMarksPredictedEditVerified(t *testing.T) {
	edits := []EditRecord{testEdit("edit-1", 0.1, 0.2, "increase", 0.9)}
	observations := testObservations("edit-1", []float64{0.19, 0.2, 0.21}, true)
	report, err := Verify(DefaultConfig(), edits, observations)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "clean" || report.Status != "shadow" {
		t.Fatalf("report = %+v", report)
	}
	if report.Verified != 1 || report.Falsified != 0 || edits[0].Status != "verified" {
		t.Fatalf("report = %+v edit = %+v", report, edits[0])
	}
	if report.Calibration < 0.8 {
		t.Fatalf("calibration = %v", report.Calibration)
	}
}

func TestVerifyFalsifiesDirectionAndSafety(t *testing.T) {
	edits := []EditRecord{
		testEdit("edit-1", 0.1, 0.2, "increase", 0.9),
		testEdit("edit-2", 0.1, 0.2, "increase", 0.9),
	}
	observations := append(
		testObservations("edit-1", []float64{0.1, 0.09, 0.08}, true),
		testObservations("edit-2", []float64{0.2, 0.2, 0.2}, false)...,
	)
	report, err := Verify(DefaultConfig(), edits, observations)
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "investigate" || report.Falsified != 2 {
		t.Fatalf("report = %+v", report)
	}
	if edits[0].Status != "falsified" || edits[1].Status != "falsified" {
		t.Fatalf("edits = %+v", edits)
	}
	if len(report.Signals) < 2 {
		t.Fatalf("signals = %v", report.Signals)
	}
}

func TestVerifyPendingOnLowSampleCount(t *testing.T) {
	edits := []EditRecord{testEdit("edit-1", 0.1, 0.2, "increase", 0.9)}
	report, err := Verify(DefaultConfig(), edits, testObservations("edit-1", []float64{0.2}, true))
	if err != nil {
		t.Fatal(err)
	}
	if report.Verdict != "insufficient_data" || report.Pending != 1 {
		t.Fatalf("report = %+v", report)
	}
}

func TestConfigValidation(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MinObservations = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}
