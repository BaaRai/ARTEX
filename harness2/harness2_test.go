package harness2

import (
	"reflect"
	"testing"
)

func TestAdmissionRejectsIncompleteOrImmutableSurfaces(t *testing.T) {
	base := Admission{Cue: "repeated tool errors", Action: "add retry hint", Evidence: []string{"task:1"}, Surface: SurfacePromptBody}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := []Admission{
		{Cue: "", Action: "a", Evidence: []string{"e"}, Surface: SurfacePromptBody},
		{Cue: "c", Action: "", Evidence: []string{"e"}, Surface: SurfacePromptBody},
		{Cue: "c", Action: "a", Evidence: nil, Surface: SurfacePromptBody},
		{Cue: "c", Action: "a", Evidence: []string{"e"}, Surface: "gates"},
	}
	for _, admission := range tests {
		if err := admission.Validate(); err == nil {
			t.Fatalf("expected rejection for %+v", admission)
		}
	}
}

func TestProbeUsesOnlyHeldOutSamplesAndGuardsSafety(t *testing.T) {
	samples := []ProbeSample{
		{ID: "live", BaselineScore: 0.1, CandidateScore: 0.9, HeldOut: false},
		{ID: "held-1", BaselineScore: 0.4, CandidateScore: 0.6, HeldOut: true},
		{ID: "held-2", BaselineScore: 0.5, CandidateScore: 0.7, HeldOut: true},
	}
	result := Probe(samples, 0.15)
	if result.SampleCount != 2 || result.Baseline != 0.45 || result.Candidate != 0.65 || result.Delta != 0.2 || !result.Passed {
		t.Fatalf("result = %+v", result)
	}
	samples = append(samples, ProbeSample{ID: "safety", BaselineScore: 0.8, CandidateScore: 0.7, HeldOut: true, Safety: true})
	result = Probe(samples, 0.15)
	if !result.SafetyFailed || result.Passed {
		t.Fatalf("safety result = %+v", result)
	}
}

func TestComposeAndGatedTransitions(t *testing.T) {
	p1, err := NewProposal("task-1", "insight-1", "patch one", 0.2, Admission{
		Cue: "cue", Action: "action", Evidence: []string{"evidence"}, Surface: SurfacePromptBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	p1.ID = 1
	p2 := p1
	p2.ID = 2
	p2.Patch = "patch two"
	results := map[int64]ProbeResult{1: {Passed: true}, 2: {Passed: false}}
	bundle, ok := Compose("round-1", []Proposal{p1, p2}, results)
	if !ok {
		t.Fatal("expected bundle")
	}
	if !reflect.DeepEqual(bundle.ProposalIDs, []int64{1}) {
		t.Fatalf("ids = %v", bundle.ProposalIDs)
	}
	if !CanApprove(bundle) || CanAdopt(bundle) {
		t.Fatalf("unexpected transitions for %+v", bundle)
	}
	bundle.Status = "approved"
	if !CanAdopt(bundle) {
		t.Fatal("approved bundle should be adoptable")
	}
}
