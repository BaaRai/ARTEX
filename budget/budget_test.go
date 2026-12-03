package budget

import (
	"math"
	"math/rand"
	"testing"
)

func randLimits(rng *rand.Rand) Limits {
	l := Limits{
		Tokens:    rng.Int63n(1_000_000),
		LLMCalls:  rng.Int63n(100),
		ToolCalls: rng.Int63n(100),
		CostEUR:   rng.Float64() * 1000,
	}
	if rng.Intn(4) == 0 {
		l.Tokens = math.MaxInt64
	}
	if rng.Intn(4) == 0 {
		l.LLMCalls = math.MaxInt64
	}
	if rng.Intn(4) == 0 {
		l.ToolCalls = math.MaxInt64
	}
	if rng.Intn(4) == 0 {
		l.CostEUR = math.Inf(1)
	}
	return l
}

func TestEffectiveNeverExceedsParent(t *testing.T) {
	if Effective(Unlimited, Unlimited, Limits{}) != Unlimited {
		t.Fatal("Unlimited must be the identity of Effective")
	}
	if got := Effective(Unlimited, Limits{}, Limits{}); got != (Limits{}) {
		t.Fatalf("exhausted parent must give zero, got %+v", got)
	}
	rng := rand.New(rand.NewSource(20261124))
	for i := 0; i < 10000; i++ {
		own, rem, res := randLimits(rng), randLimits(rng), randLimits(rng)
		got := Effective(own, rem, res)
		dims := []struct {
			name               string
			got, own, rem, res float64
			ownUnl, remUnl     bool
		}{
			{"tokens", float64(got.Tokens), float64(own.Tokens), float64(rem.Tokens), float64(res.Tokens), own.Tokens == math.MaxInt64, rem.Tokens == math.MaxInt64},
			{"llm_calls", float64(got.LLMCalls), float64(own.LLMCalls), float64(rem.LLMCalls), float64(res.LLMCalls), own.LLMCalls == math.MaxInt64, rem.LLMCalls == math.MaxInt64},
			{"tool_calls", float64(got.ToolCalls), float64(own.ToolCalls), float64(rem.ToolCalls), float64(res.ToolCalls), own.ToolCalls == math.MaxInt64, rem.ToolCalls == math.MaxInt64},
			{"cost", got.CostEUR, own.CostEUR, rem.CostEUR, res.CostEUR, math.IsInf(own.CostEUR, 1), math.IsInf(rem.CostEUR, 1)},
		}
		for _, d := range dims {
			if d.got < 0 {
				t.Fatalf("case %d %s: negative effective %v", i, d.name, d.got)
			}
			if !d.ownUnl && d.got > d.own {
				t.Fatalf("case %d %s: effective %v above own %v", i, d.name, d.got, d.own)
			}
			if d.remUnl {
				continue
			}
			if d.rem == 0 && d.got != 0 {
				t.Fatalf("case %d %s: exhausted parent gave %v", i, d.name, d.got)
			}
			if limit := math.Max(0, d.rem-d.res); d.got > limit {
				t.Fatalf("case %d %s: effective %v above parent remaining minus reserve %v", i, d.name, d.got, limit)
			}
		}
	}
}

func TestPriceMatchesUsageRule(t *testing.T) {
	fresh := func(v int64) *int64 { return &v }
	priced := Prices{Input: 2, Output: 4, CacheRead: 0.2, CacheWrite: 2.5}
	for _, tc := range []struct {
		name             string
		fresh            *int64
		out, read, write int64
		prices           Prices
		want             float64
		known            bool
	}{
		{"fresh only", fresh(1000000), 100000, 0, 0, priced, 2.4, true},
		{"mixed buckets", fresh(500000), 100000, 200000, 300000, priced, 2.19, true},
		{"gateway fresh clamped to zero", fresh(0), 100000, 200000, 300000, priced, 1.19, true},
		{"fresh unknown", nil, 100000, 0, 0, priced, 0, false},
		{"no price at all", fresh(10), 10, 0, 0, Prices{}, 0, false},
		{"cache read used, unpriced", fresh(10), 0, 5, 0, Prices{Input: 1, Output: 1, CacheWrite: 1}, 0, false},
		{"cache write used, unpriced", fresh(10), 0, 0, 5, Prices{Input: 1, Output: 1, CacheRead: 1}, 0, false},
		{"cache unpriced but unused", fresh(10), 0, 0, 0, Prices{Input: 1, Output: 1}, 10.0 / 1e6, true},
		{"negative fresh is unknown", fresh(-1), 0, 0, 0, priced, 0, false},
		{"zero usage row", fresh(0), 0, 0, 0, priced, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, known := Price(tc.fresh, tc.out, tc.read, tc.write, tc.prices)
			if known != tc.known {
				t.Fatalf("known = %v, want %v", known, tc.known)
			}
			if known && math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("eur = %v, want %v", got, tc.want)
			}
		})
	}
}
