package learning

import (
	"reflect"
	"testing"
)

func TestBuildInsightRules(t *testing.T) {
	tests := []struct {
		name   string
		sample Sample
		want   Insight
	}{
		{
			name:   "high token delta",
			sample: Sample{DeltaPct: 26},
			want:   Insight{Name: "reduce_context", Condition: "token_delta_high", Action: "enable_rag_or_cache", Status: "shadow", Confidence: 0.8},
		},
		{
			name:   "cache hit",
			sample: Sample{CacheHit: true},
			want:   Insight{Name: "reuse_prompt_cache", Condition: "cache_hit", Action: "keep_stable_prefix", Status: "shadow", Confidence: 0.95},
		},
		{
			name:   "quality failure",
			sample: Sample{QualityLabel: "fail"},
			want:   Insight{Name: "review_quality", Condition: "quality_regression", Action: "inspect_failed_call", Status: "shadow", Confidence: 0.9},
		},
		{
			name:   "default",
			sample: Sample{QualityLabel: "pass"},
			want:   Insight{Name: "observe", Condition: "no_signal", Action: "collect_more_data", Status: "shadow", Confidence: 0.3},
		},
		{
			name:   "delta at boundary",
			sample: Sample{DeltaPct: 25},
			want:   Insight{Name: "observe", Condition: "no_signal", Action: "collect_more_data", Status: "shadow", Confidence: 0.3},
		},
		{
			name:   "delta takes precedence over cache",
			sample: Sample{DeltaPct: 30, CacheHit: true, QualityLabel: "fail"},
			want:   Insight{Name: "reduce_context", Condition: "token_delta_high", Action: "enable_rag_or_cache", Status: "shadow", Confidence: 0.8},
		},
		{
			name:   "cache takes precedence over quality",
			sample: Sample{CacheHit: true, QualityLabel: "failure"},
			want:   Insight{Name: "reuse_prompt_cache", Condition: "cache_hit", Action: "keep_stable_prefix", Status: "shadow", Confidence: 0.95},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := BuildInsight(tt.sample); got != tt.want {
				t.Fatalf("BuildInsight(%+v) = %+v, want %+v", tt.sample, got, tt.want)
			}
		})
	}
}

func TestEvaluateAggregatesByName(t *testing.T) {
	samples := []Sample{
		{QualityLabel: "pass"},
		{TaskID: "other"},
		{DeltaPct: 30},
		{DeltaPct: 40},
		{CacheHit: true},
		{QualityLabel: "fail"},
	}
	want := []Insight{
		{Name: "observe", Condition: "no_signal", Action: "collect_more_data", Status: "shadow", Confidence: 0.3},
		{Name: "reduce_context", Condition: "token_delta_high", Action: "enable_rag_or_cache", Status: "shadow", Confidence: 0.8},
		{Name: "reuse_prompt_cache", Condition: "cache_hit", Action: "keep_stable_prefix", Status: "shadow", Confidence: 0.95},
		{Name: "review_quality", Condition: "quality_regression", Action: "inspect_failed_call", Status: "shadow", Confidence: 0.9},
	}
	got := Evaluate(samples)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Evaluate(%+v) = %+v, want %+v", samples, got, want)
	}
}

func TestAggregateInsightsKeepsHighestConfidence(t *testing.T) {
	input := []Insight{
		{Name: "b", Condition: "low", Confidence: 0.4},
		{Name: "a", Condition: "high", Confidence: 0.9},
		{Name: "b", Condition: "high", Confidence: 0.7},
	}
	want := []Insight{
		{Name: "a", Condition: "high", Confidence: 0.9},
		{Name: "b", Condition: "high", Confidence: 0.7},
	}
	if got := aggregateInsights(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("aggregateInsights(%+v) = %+v, want %+v", input, got, want)
	}
}

func TestCanPromote(t *testing.T) {
	high := Insight{Name: "high", Status: "shadow", Confidence: 0.9}
	threshold := Insight{Name: "threshold", Status: "shadow", Confidence: 0.85}
	low := Insight{Name: "low", Status: "shadow", Confidence: 0.84}
	promoted := Insight{Name: "promoted", Status: "promoted", Confidence: 0.99}

	tests := []struct {
		name    string
		insight []Insight
		min     float64
		want    bool
	}{
		{name: "empty", insight: nil, min: 0, want: false},
		{name: "default threshold passes", insight: []Insight{high}, min: 0, want: true},
		{name: "default threshold boundary passes", insight: []Insight{threshold}, min: 0, want: true},
		{name: "default threshold fails", insight: []Insight{low}, min: 0, want: false},
		{name: "negative threshold uses default", insight: []Insight{high}, min: -1, want: true},
		{name: "negative threshold rejects low", insight: []Insight{low}, min: -1, want: false},
		{name: "custom threshold fails", insight: []Insight{high}, min: 0.91, want: false},
		{name: "custom threshold boundary passes", insight: []Insight{high}, min: 0.9, want: true},
		{name: "non shadow fails", insight: []Insight{promoted}, min: 0, want: false},
		{name: "mixed fails", insight: []Insight{high, low}, min: 0, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CanPromote(tt.insight, tt.min); got != tt.want {
				t.Fatalf("CanPromote(%+v, %v) = %v, want %v", tt.insight, tt.min, got, tt.want)
			}
		})
	}
}

func TestPromoteReturnsCopies(t *testing.T) {
	input := []Insight{
		{Name: "a", Status: "shadow", Confidence: 0.9},
		{Name: "b", Status: "shadow", Confidence: 0.8},
	}
	got := Promote(input)
	if len(got) != len(input) {
		t.Fatalf("Promote returned %d insights, want %d", len(got), len(input))
	}
	for i := range input {
		if got[i].Status != "promoted" {
			t.Errorf("Promote result[%d].Status = %q, want promoted", i, got[i].Status)
		}
		if input[i].Status != "shadow" {
			t.Errorf("Promote mutated input[%d].Status = %q", i, input[i].Status)
		}
	}
	got[0].Name = "mutated"
	if input[0].Name != "a" {
		t.Fatalf("Promote result shares storage with input: input[0].Name = %q", input[0].Name)
	}
	if Promote(nil) != nil {
		t.Fatal("Promote(nil) should return nil")
	}
}
