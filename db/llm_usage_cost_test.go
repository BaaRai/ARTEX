package db

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// TestApplyCostEurRules pins the dashboard pricing rules that applyCostEur must keep: an all-zero
// profile stays unpriced, a used cache bucket without a price is unknown, a pre-marked unknown stays
// unknown, a missing fresh figure falls back to the per-profile clamp, and an unknown profile is unpriced.
func TestApplyCostEurRules(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	stamp := time.Now().UnixNano()
	priced := fmt.Sprintf("cost-rule-priced-%d", stamp)
	zero := fmt.Sprintf("cost-rule-zero-%d", stamp)
	noCacheRead := fmt.Sprintf("cost-rule-nocr-%d", stamp)
	for _, p := range []*LLMProfile{
		{Name: priced, Format: "anthropic", Model: "fixture", PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 2.5},
		{Name: zero, Format: "anthropic", Model: "fixture"},
		{Name: noCacheRead, Format: "anthropic", Model: "fixture", PriceInputPerM: 2, PriceOutputPerM: 4},
	} {
		id, err := d.SaveProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
	}
	fresh := func(v int) *int { return &v }
	for _, tc := range []struct {
		name       string
		row        ProfileUsage
		wantCost   *float64
		wantUnknwn bool
	}{
		{"fresh nil falls back to clamp of sums", ProfileUsage{ProfileName: priced, InputTokens: 1000000, OutputTokens: 100000}, ptr(2.4), false},
		{"fresh figure is used when present", ProfileUsage{ProfileName: priced, InputTokens: 1000000, OutputTokens: 100000, FreshInputTokens: fresh(0)}, ptr(0.4), false},
		{"all-zero profile stays unpriced, not unknown", ProfileUsage{ProfileName: zero, InputTokens: 1000, OutputTokens: 100}, nil, false},
		{"used cache read without price is unknown", ProfileUsage{ProfileName: noCacheRead, InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 10}, nil, true},
		{"pre-marked unknown stays unknown", ProfileUsage{ProfileName: priced, InputTokens: 1000000, CostUnknown: true}, nil, true},
		{"profile without a row is unpriced", ProfileUsage{ProfileName: "missing-" + priced, InputTokens: 1000}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := []ProfileUsage{tc.row}
			if err := applyCostEur(d, out); err != nil {
				t.Fatal(err)
			}
			got := out[0]
			if got.CostUnknown != tc.wantUnknwn {
				t.Fatalf("CostUnknown = %v, want %v", got.CostUnknown, tc.wantUnknwn)
			}
			if (got.CostEur == nil) != (tc.wantCost == nil) {
				t.Fatalf("CostEur = %v, want %v", got.CostEur, tc.wantCost)
			}
			if tc.wantCost != nil && math.Abs(*got.CostEur-*tc.wantCost) > 1e-9 {
				t.Fatalf("CostEur = %v, want %v", *got.CostEur, *tc.wantCost)
			}
		})
	}
}

func ptr(v float64) *float64 { return &v }
