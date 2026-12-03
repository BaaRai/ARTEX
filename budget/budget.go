// Package budget holds the pure arithmetic of the observe-only budget ledger: limits, spend,
// the hierarchical effective limit, crossings and the EUR price rule. It holds numbers, ids,
// profile names and counts only. It has no I/O and no goroutines of its own.
package budget

import (
	"math"
	"time"
)

// Unlimited is the identity of Effective: every dimension is unbounded.
// The zero Limits value is a budget that is already exhausted, not an unlimited one.
var Unlimited = Limits{
	Tokens:    math.MaxInt64,
	LLMCalls:  math.MaxInt64,
	ToolCalls: math.MaxInt64,
	CostEUR:   math.Inf(1),
}

// Limits is one level's budget per dimension.
type Limits struct {
	Tokens    int64
	LLMCalls  int64
	ToolCalls int64
	CostEUR   float64
}

// Spend is the meter of one level. Tokens is input plus output; cache buckets are reported
// next to it and are not added to it. FreshInput is summed per call, never recomputed from sums.
type Spend struct {
	Tokens     int64
	Input      int64
	FreshInput int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	LLMCalls   int64
	ToolCalls  int64
	LLMTime    time.Duration
}

// Usage is the usage of one LLM call as the provider reported it.
type Usage struct {
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	Latency    time.Duration
}

// Prices are EUR per one million tokens, per bucket.
type Prices struct {
	Input      float64
	Output     float64
	CacheRead  float64
	CacheWrite float64
}

// Effective returns min(own, parent remaining minus parent reserve) per dimension, never negative.
// Unlimited is the identity of min, so an unlimited own limit under an unlimited parent stays unlimited.
func Effective(own, parentRemaining, parentReserve Limits) Limits {
	return Limits{
		Tokens:    min(nonNegInt(own.Tokens), subInt(parentRemaining.Tokens, parentReserve.Tokens)),
		LLMCalls:  min(nonNegInt(own.LLMCalls), subInt(parentRemaining.LLMCalls, parentReserve.LLMCalls)),
		ToolCalls: min(nonNegInt(own.ToolCalls), subInt(parentRemaining.ToolCalls, parentReserve.ToolCalls)),
		CostEUR:   min(nonNegFloat(own.CostEUR), subFloat(parentRemaining.CostEUR, parentReserve.CostEUR)),
	}
}

// Reserve is the amount kept back at a level: max(5 % of the limit, floor). Unlimited dimensions reserve nothing.
func Reserve(limit Limits) Limits {
	return Limits{
		Tokens:    int64(reserveOf(limitFloat(limit.Tokens), reserveTokensFloor)),
		LLMCalls:  int64(reserveOf(limitFloat(limit.LLMCalls), reserveCallsFloor)),
		ToolCalls: int64(reserveOf(limitFloat(limit.ToolCalls), reserveCallsFloor)),
		CostEUR:   reserveOf(limit.CostEUR, 0),
	}
}

// Price converts one profile's spend into EUR with the usage dashboard's rule. fresh is the
// clamped fresh input of the same spend; nil means unknown. known is false when fresh is nil or
// negative, when a count is negative, when the profile has no price at all, or when a cache bucket
// that is used has no price. Input and output with a zero price are priced (at zero).
func Price(fresh *int64, output, cacheRead, cacheWrite int64, p Prices) (eur float64, known bool) {
	if fresh == nil || *fresh < 0 || output < 0 || cacheRead < 0 || cacheWrite < 0 {
		return 0, false
	}
	if p == (Prices{}) {
		return 0, false
	}
	// Legacy profile storage represents absent and zero cache tariffs alike; zero is unknown when used.
	if (cacheRead > 0 && p.CacheRead == 0) || (cacheWrite > 0 && p.CacheWrite == 0) {
		return 0, false
	}
	cost := float64(*fresh)/1e6*p.Input + float64(output)/1e6*p.Output +
		float64(cacheRead)/1e6*p.CacheRead + float64(cacheWrite)/1e6*p.CacheWrite
	return cost, true
}

const (
	reservePercentDivisor = 20 // 5 %
	reserveTokensFloor    = 20_000
	reserveCallsFloor     = 2
	unlimitedFloat        = float64(math.MaxInt64)
)

func reserveOf(limit, floor float64) float64 {
	if math.IsInf(limit, 1) || limit >= unlimitedFloat {
		return 0
	}
	return math.Max(limit/reservePercentDivisor, floor)
}

func limitFloat(v int64) float64 { return float64(v) }

func nonNegInt(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func nonNegFloat(v float64) float64 {
	if v < 0 {
		return 0
	}
	return v
}

// subInt is a - b, never below zero; an unlimited a stays unlimited.
func subInt(a, b int64) int64 {
	if a == math.MaxInt64 {
		return a
	}
	return max(0, a-b)
}

// subFloat is a - b, never below zero; an unlimited a stays unlimited.
func subFloat(a, b float64) float64 {
	if math.IsInf(a, 1) {
		return a
	}
	return max(0, a-b)
}
