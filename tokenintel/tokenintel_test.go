package tokenintel

import (
	"reflect"
	"strings"
	"testing"
)

func TestEstimateTokensCases(t *testing.T) {
	tests := []struct {
		name  string
		parts []string
		want  int
	}{
		{name: "no parts", parts: nil, want: 0},
		{name: "all empty parts", parts: []string{"", "", ""}, want: 0},
		{name: "one word is ceil runes over four plus ceil words over ten", parts: []string{"hello"}, want: 3},
		{name: "two words are counted per part", parts: []string{"hello world"}, want: 4},
		{name: "ten words cross the word adjustment boundary", parts: []string{"a b c d e f g h i j"}, want: 6},
		{name: "eleven words cross the word adjustment boundary", parts: []string{"a b c d e f g h i j k"}, want: 8},
		{name: "unicode runes are counted", parts: []string{"héllo 世界"}, want: 3},
		{name: "cjk runes are counted", parts: []string{"你好世界"}, want: 2},
		{name: "whitespace contributes runes but no words", parts: []string{"   "}, want: 1},
		{name: "parts are estimated independently", parts: []string{"hello", "world"}, want: 6},
		{name: "mixed parts", parts: []string{"hello world", "", "你好世界", "x"}, want: 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EstimateTokens(tt.parts...); got != tt.want {
				t.Fatalf("EstimateTokens(%q) = %d, want %d", tt.parts, got, tt.want)
			}
		})
	}
}

func TestEstimateTokensDeterministic(t *testing.T) {
	parts := []string{"first part", "second part", "你好"}
	first := EstimateTokens(parts...)
	for i := 0; i < 10; i++ {
		if got := EstimateTokens(parts...); got != first {
			t.Fatalf("call %d = %d, want %d", i, got, first)
		}
	}
	if EstimateTokens(parts...) <= EstimateTokens(parts[0]) {
		t.Fatalf("adding parts did not increase the estimate")
	}
}

func TestComputeDiff(t *testing.T) {
	got := ComputeDiff(120, 80, 100, 60, 300, 100)
	want := Diff{
		ActualIn: 120, ActualOut: 80,
		LocalIn: 100, LocalOut: 60,
		DeltaIn: 20, DeltaOut: 20,
		DeltaPct: 25, SavingPct: 50,
	}
	if got != want {
		t.Fatalf("ComputeDiff() = %+v, want %+v", got, want)
	}
}

func TestComputeDiffRoundsPercentages(t *testing.T) {
	got := ComputeDiff(4, 0, 3, 0, 3, 0)
	if got.DeltaPct != 33.33 || got.SavingPct != -33.33 {
		t.Fatalf("rounded percentages = %v, %v; want 33.33, -33.33", got.DeltaPct, got.SavingPct)
	}

	got = ComputeDiff(5, 0, 3, 0, 3, 0)
	if got.DeltaPct != 66.67 || got.SavingPct != -66.67 {
		t.Fatalf("rounded percentages = %v, %v; want 66.67, -66.67", got.DeltaPct, got.SavingPct)
	}
}

func TestComputeDiffZeroTotals(t *testing.T) {
	tests := []struct {
		name                                   string
		actualIn, actualOut, localIn, localOut int
		baselineIn, baselineOut                int
		wantDeltaPct, wantSavingPct            float64
	}{
		{name: "all zero", actualIn: 0, actualOut: 0, localIn: 0, localOut: 0, baselineIn: 0, baselineOut: 0, wantDeltaPct: 0, wantSavingPct: 0},
		{name: "zero local total", actualIn: 50, actualOut: 0, localIn: 0, localOut: 0, baselineIn: 100, baselineOut: 0, wantDeltaPct: 0, wantSavingPct: 50},
		{name: "zero baseline total", actualIn: 50, actualOut: 0, localIn: 100, localOut: 0, baselineIn: 0, baselineOut: 0, wantDeltaPct: -50, wantSavingPct: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ComputeDiff(tt.actualIn, tt.actualOut, tt.localIn, tt.localOut, tt.baselineIn, tt.baselineOut)
			if got.DeltaPct != tt.wantDeltaPct || got.SavingPct != tt.wantSavingPct {
				t.Fatalf("percentages = %v, %v; want %v, %v", got.DeltaPct, got.SavingPct, tt.wantDeltaPct, tt.wantSavingPct)
			}
		})
	}
}

func TestComputeDiffDeltasWithZeroTotals(t *testing.T) {
	got := ComputeDiff(5, 7, 2, 3, 0, 0)
	if got.DeltaIn != 3 || got.DeltaOut != 4 {
		t.Fatalf("deltas = %d, %d; want 3, 4", got.DeltaIn, got.DeltaOut)
	}
	if !reflect.DeepEqual(got, Diff{ActualIn: 5, ActualOut: 7, LocalIn: 2, LocalOut: 3, DeltaIn: 3, DeltaOut: 4, DeltaPct: 140}) {
		t.Fatalf("unexpected diff: %+v", got)
	}
}

func TestEstimateSavedTokens(t *testing.T) {
	tests := []struct {
		name             string
		baseline, actual int
		want             int
	}{
		{name: "saved", baseline: 1000, actual: 700, want: 300},
		{name: "no change", baseline: 1000, actual: 1000, want: 0},
		{name: "increase is not savings", baseline: 700, actual: 1000, want: 0},
		{name: "zero baseline", baseline: 0, actual: 100, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EstimateSavedTokens(tt.baseline, tt.actual); got != tt.want {
				t.Fatalf("EstimateSavedTokens(%d, %d) = %d, want %d", tt.baseline, tt.actual, got, tt.want)
			}
		})
	}
}

func TestQualityScore(t *testing.T) {
	tests := []struct {
		label QualityLabel
		want  float64
	}{
		{QualitySuccess, 1},
		{QualityHumanApproved, 1},
		{QualityPartial, 0.5},
		{QualityCacheHit, 0.5},
		{QualityRagHit, 0.5},
		{QualityFailure, 0},
		{QualityToolError, 0},
		{QualityLabel("unknown"), 0},
		{QualityLabel(""), 0},
	}
	for _, tt := range tests {
		if got := QualityScore(tt.label); got != tt.want {
			t.Fatalf("QualityScore(%q) = %v, want %v", tt.label, got, tt.want)
		}
	}
}

func TestPromptVersionStable(t *testing.T) {
	base := PromptVersion("gpt-4o", 3, 1024)
	if len(base) != 12 {
		t.Fatalf("version length = %d, want 12", len(base))
	}
	for _, r := range base {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("version %q contains non-hex character %q", base, r)
		}
	}
	for i := 0; i < 10; i++ {
		if got := PromptVersion("gpt-4o", 3, 1024); got != base {
			t.Fatalf("call %d = %q, want %q", i, got, base)
		}
	}
}

func TestPromptVersionSensitiveToInputs(t *testing.T) {
	inputs := []struct {
		model     string
		tools     int
		systemLen int
	}{
		{"gpt-4o", 3, 1024},
		{"gpt-4o-mini", 3, 1024},
		{"gpt-4o", 4, 1024},
		{"gpt-4o", 3, 1025},
	}
	seen := map[string]bool{}
	for _, in := range inputs {
		version := PromptVersion(in.model, in.tools, in.systemLen)
		if seen[version] {
			t.Fatalf("duplicate version %q for %+v", version, in)
		}
		seen[version] = true
	}
}
