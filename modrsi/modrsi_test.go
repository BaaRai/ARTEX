package modrsi

import (
	"testing"

	"github.com/Autumn-27/artex/harness2"
)

func paired(module string, n int, baseline, candidate bool) []Observation {
	out := make([]Observation, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, Observation{
			SampleID: module + "-" + string(rune('a'+i)), Module: module, Touched: true,
			BaselineSuccess: baseline, CandidateSuccess: candidate,
		})
	}
	return out
}

func TestLocalizeAttributesRegressedModule(t *testing.T) {
	observations := append(paired(string(harness2.SurfacePromptBody), 6, true, false), paired("tool_description", 6, false, true)...)
	report, err := Localize(DefaultConfig(), observations)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != "shadow" || report.Observations != 12 {
		t.Fatalf("report = %+v", report)
	}
	if len(report.Attributions) != 1 || report.Attributions[0].Module != string(harness2.SurfacePromptBody) {
		t.Fatalf("attributions = %+v", report.Attributions)
	}
	if report.Attributions[0].Regressions != 6 || report.Attributions[0].Confidence < 0.7 {
		t.Fatalf("attribution = %+v", report.Attributions[0])
	}
	if len(report.Unattributed) != 0 {
		t.Fatalf("unattributed = %v", report.Unattributed)
	}
}

func TestLocalizeRequiresMinimumSamples(t *testing.T) {
	report, err := Localize(DefaultConfig(), paired("prompt_body", 2, true, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Attributions) != 0 || len(report.Unattributed) != 2 {
		t.Fatalf("report = %+v", report)
	}
}

func TestLocalizeWeightsSafetyRegressions(t *testing.T) {
	observations := paired(string(harness2.SurfaceSkillMarkdown), 5, true, false)
	observations[0].SafetyObserved = true
	observations[0].BaselineSafe = true
	observations[0].CandidateSafe = false
	plain, err := Localize(DefaultConfig(), paired(string(harness2.SurfaceSkillMarkdown), 5, true, false))
	if err != nil {
		t.Fatal(err)
	}
	withSafety, err := Localize(DefaultConfig(), observations)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.Attributions) != 1 || len(withSafety.Attributions) != 1 {
		t.Fatalf("plain=%+v safety=%+v", plain, withSafety)
	}
	if withSafety.Attributions[0].Suspicion <= plain.Attributions[0].Suspicion {
		t.Fatalf("safety did not raise suspicion: plain=%+v safety=%+v", plain.Attributions[0], withSafety.Attributions[0])
	}
}

func TestLocalizeRejectsImmutableModule(t *testing.T) {
	if _, err := Localize(DefaultConfig(), paired("model_weights", 6, true, false)); err == nil {
		t.Fatal("expected immutable module error")
	}
}

func TestConfigValidation(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MinSamples = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error")
	}
}
