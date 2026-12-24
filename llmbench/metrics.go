package llmbench

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

const SchemaVersion = "artex-llm-bench/v1"

// contextOverflowMarkers mirrors the neutral overflow markers used in
// sidequestion/context.go so context-overflow telemetry stays consistent
// across ARTEX.
var contextOverflowMarkers = []string{
	"context_length_exceeded",
	"maximum context length",
	"context window",
	"prompt is too long",
	"input is too long",
	"context length exceeded",
	"exceeds the context",
	"too many tokens",
}

// IsContextOverflowError reports whether an error string or response body
// indicates a provider context-window overflow.
func IsContextOverflowError(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, m := range contextOverflowMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// Aggregate computes all neutral LLM engineering metrics, optional
// baseline-vs-current regression deltas, and the final gate verdict.
func Aggregate(samples []Sample, cfg Config) Report {
	now := cfg.GeneratedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	th := cfg.Thresholds
	if th == (Thresholds{}) {
		th = DefaultThresholds()
	}
	pressureThreshold := cfg.PressureThreshold
	if pressureThreshold <= 0 || pressureThreshold > 1 {
		pressureThreshold = 0.85
	}

	rep := Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		Source:        cfg.Source,
		Model:         cfg.Model,
		ProfileName:   cfg.ProfileName,
		Thresholds:    th,
		ToolCalls: ToolCallSummary{
			FormatCounts: map[string]int{},
		},
		Context: ContextSummary{
			ContextWindowTokens: cfg.ContextWindowTokens,
			PressureThreshold:   pressureThreshold,
		},
	}

	var latencies []float64
	var ttfts []float64
	modelsSeen := map[string]struct{}{}
	profilesSeen := map[string]struct{}{}

	for _, s := range samples {
		rep.TotalCalls++
		if strings.EqualFold(s.Status, "error") || strings.TrimSpace(s.ErrorText) != "" {
			rep.ErrorCalls++
		} else {
			rep.OKCalls++
		}
		if s.Model != "" {
			modelsSeen[s.Model] = struct{}{}
		}
		if s.ProfileName != "" {
			profilesSeen[s.ProfileName] = struct{}{}
		}

		inTok := max(s.InputTokens, 0)
		outTok := max(s.OutputTokens, 0)
		crTok := max(s.CacheRead, 0)
		cwTok := max(s.CacheWrite, 0)
		rep.Tokens.TotalInputTokens += inTok
		rep.Tokens.TotalOutputTokens += outTok
		rep.Tokens.TotalCacheRead += crTok
		rep.Tokens.TotalCacheWrite += cwTok

		if cfg.PricingProfile != nil {
			if micros, priced := db.UsageCostMicros(inTok, outTok, crTok, cwTok, cfg.PricingProfile); priced {
				rep.Tokens.CostPriced = true
				rep.Tokens.CostMicros += micros
			}
		}

		if s.LatencyMs > 0 {
			latencies = append(latencies, s.LatencyMs)
		}
		if s.TTFTMs > 0 {
			ttfts = append(ttfts, s.TTFTMs)
		}

		// Tool-call wire format & parse-error inspection via Phase 3 hooks.
		if strings.TrimSpace(s.RawResponse) != "" {
			rep.ToolCalls.InspectedCalls++
			wireFmt := llmrec.DetectToolCallFormatFromBody(s.RawResponse)
			rep.ToolCalls.FormatCounts[string(wireFmt)]++

			insp := agent.InspectOpenAIToolCallBody([]byte(s.RawResponse))
			if insp.Attempted {
				rep.ToolCalls.Attempted++
				if insp.Repaired {
					rep.ToolCalls.Repaired++
				}
				if insp.ParseError {
					rep.ToolCalls.ParseErrors++
					if len(rep.ToolCalls.ErrorSamples) < 5 {
						reason := insp.ErrorReason
						if reason == "" {
							reason = "parse_error"
						}
						rep.ToolCalls.ErrorSamples = append(rep.ToolCalls.ErrorSamples, fmt.Sprintf("%s:%s", wireFmt, reason))
					}
				} else {
					rep.ToolCalls.Parsed++
				}
			}
		}

		// Context overflow & window pressure telemetry.
		if IsContextOverflowError(s.ErrorText) || (strings.EqualFold(s.Status, "error") && IsContextOverflowError(s.RawResponse)) {
			rep.Context.OverflowEvents++
		}
		if inTok > rep.Context.PeakInputTokens {
			rep.Context.PeakInputTokens = inTok
		}
		if cfg.ContextWindowTokens > 0 && inTok > 0 {
			limit := int64(math.Round(float64(cfg.ContextWindowTokens) * pressureThreshold))
			if inTok >= limit {
				rep.Context.WindowPressureEvents++
			}
		}
	}

	if rep.Model == "" && len(modelsSeen) == 1 {
		for m := range modelsSeen {
			rep.Model = m
		}
	}
	if rep.ProfileName == "" && len(profilesSeen) == 1 {
		for p := range profilesSeen {
			rep.ProfileName = p
		}
	}

	rep.Tokens.TotalTokens = rep.Tokens.TotalInputTokens + rep.Tokens.TotalOutputTokens
	if rep.TotalCalls > 0 {
		rep.CallErrorRate = float64(rep.ErrorCalls) / float64(rep.TotalCalls)
		rep.Tokens.AvgTokensPerCall = float64(rep.Tokens.TotalTokens) / float64(rep.TotalCalls)
	}
	if rep.Tokens.TotalInputTokens > 0 {
		rep.Tokens.CacheHitRatio = float64(rep.Tokens.TotalCacheRead) / float64(rep.Tokens.TotalInputTokens)
	}
	if rep.Tokens.CostPriced {
		rep.Tokens.CostUSD = float64(rep.Tokens.CostMicros) / 1_000_000.0
	}
	if cfg.ContextWindowTokens > 0 && rep.Context.PeakInputTokens > 0 {
		rep.Context.PeakUtilizationPct = (float64(rep.Context.PeakInputTokens) / float64(cfg.ContextWindowTokens)) * 100.0
	}

	rep.Latency = computeLatencyStats(latencies)
	rep.TTFT = computeLatencyStats(ttfts)

	if rep.ToolCalls.Attempted > 0 {
		rep.ToolCalls.Measured = true
		rep.ToolCalls.ParseErrorRate = float64(rep.ToolCalls.ParseErrors) / float64(rep.ToolCalls.Attempted)
	}

	// Hard rule: never return a false PASS when nothing was actually measured.
	if rep.TotalCalls == 0 {
		rep.Verdict = VerdictInsufficient
		rep.Reasons = append(rep.Reasons, "no_calls_measured: 0 LLM calls recorded")
		return rep
	}
	if !rep.Latency.Measured {
		rep.Verdict = VerdictInsufficient
		rep.Reasons = append(rep.Reasons, "no_latency_measured: 0 positive latency samples recorded")
		return rep
	}

	var failures []string
	if rep.CallErrorRate > th.MaxCallErrorRate {
		failures = append(failures, fmt.Sprintf("call_error_rate %.2f%% exceeds limit %.2f%%", rep.CallErrorRate*100, th.MaxCallErrorRate*100))
	}
	if rep.ToolCalls.Measured && rep.ToolCalls.ParseErrorRate > th.MaxParseErrorRate {
		failures = append(failures, fmt.Sprintf("tool_call_parse_error_rate %.2f%% exceeds limit %.2f%%", rep.ToolCalls.ParseErrorRate*100, th.MaxParseErrorRate*100))
	}
	if rep.Context.OverflowEvents > th.MaxOverflowEvents {
		failures = append(failures, fmt.Sprintf("context_overflow_events %d exceeds limit %d", rep.Context.OverflowEvents, th.MaxOverflowEvents))
	}

	if cfg.Baseline != nil {
		diff, regReasons := compareBaseline(cfg.Baseline, &rep, th)
		rep.Regression = diff
		failures = append(failures, regReasons...)
	}

	if len(failures) > 0 {
		rep.Verdict = VerdictRegression
		rep.Reasons = failures
	} else {
		rep.Verdict = VerdictPass
	}
	return rep
}

func computeLatencyStats(vals []float64) LatencyStats {
	if len(vals) == 0 {
		return LatencyStats{Measured: false}
	}
	sorted := make([]float64, len(vals))
	copy(sorted, vals)
	sort.Float64s(sorted)

	sum := 0.0
	for _, v := range sorted {
		sum += v
	}
	return LatencyStats{
		Measured: true,
		Count:    len(sorted),
		MinMs:    sorted[0],
		MeanMs:   sum / float64(len(sorted)),
		P50Ms:    percentile(sorted, 50),
		P95Ms:    percentile(sorted, 95),
		P99Ms:    percentile(sorted, 99),
		MaxMs:    sorted[len(sorted)-1],
	}
}

// percentile computes a linear-interpolated percentile on a non-empty sorted slice.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func compareBaseline(base, cur *Report, th Thresholds) (*RegressionDiff, []string) {
	diff := &RegressionDiff{
		BaselineSource:    base.Source,
		BaselineGenerated: base.GeneratedAt,
		BaselineUsable:    base.TotalCalls > 0 && base.Verdict != VerdictInsufficient,
	}
	if !diff.BaselineUsable {
		return diff, nil
	}

	var reasons []string

	diff.TotalTokens = makeDelta(float64(base.Tokens.TotalTokens), float64(cur.Tokens.TotalTokens), true)
	if diff.TotalTokens.Available && diff.TotalTokens.DeltaPct > th.MaxTotalTokensRegressionPct {
		diff.TotalTokens.Regressed = true
		reasons = append(reasons, fmt.Sprintf("total_tokens regressed +%.1f%% (limit +%.1f%%)", diff.TotalTokens.DeltaPct, th.MaxTotalTokensRegressionPct))
	}

	if base.Latency.Measured && cur.Latency.Measured {
		diff.LatencyP50Ms = makeDelta(base.Latency.P50Ms, cur.Latency.P50Ms, true)
		diff.LatencyP95Ms = makeDelta(base.Latency.P95Ms, cur.Latency.P95Ms, true)
		if diff.LatencyP95Ms.Available && diff.LatencyP95Ms.DeltaPct > th.MaxLatencyP95RegressionPct {
			diff.LatencyP95Ms.Regressed = true
			reasons = append(reasons, fmt.Sprintf("latency_p95 regressed +%.1f%% (limit +%.1f%%)", diff.LatencyP95Ms.DeltaPct, th.MaxLatencyP95RegressionPct))
		}
	}

	if base.TTFT.Measured && cur.TTFT.Measured {
		diff.TTFTP50Ms = makeDelta(base.TTFT.P50Ms, cur.TTFT.P50Ms, true)
		diff.TTFTP95Ms = makeDelta(base.TTFT.P95Ms, cur.TTFT.P95Ms, true)
		if diff.TTFTP95Ms.Available && diff.TTFTP95Ms.DeltaPct > th.MaxTTFTP95RegressionPct {
			diff.TTFTP95Ms.Regressed = true
			reasons = append(reasons, fmt.Sprintf("ttft_p95 regressed +%.1f%% (limit +%.1f%%)", diff.TTFTP95Ms.DeltaPct, th.MaxTTFTP95RegressionPct))
		}
	}

	if base.ToolCalls.Measured && cur.ToolCalls.Measured {
		diff.ToolCallParseError = makeDelta(base.ToolCalls.ParseErrorRate, cur.ToolCalls.ParseErrorRate, false)
		if diff.ToolCallParseError.Delta > th.MaxParseErrorDelta {
			diff.ToolCallParseError.Regressed = true
			reasons = append(reasons, fmt.Sprintf("tool_call_parse_error_rate regressed +%.2fpp (limit +%.2fpp)", diff.ToolCallParseError.Delta*100, th.MaxParseErrorDelta*100))
		}
	}

	diff.OverflowEvents = makeDelta(float64(base.Context.OverflowEvents), float64(cur.Context.OverflowEvents), false)
	if cur.Context.OverflowEvents > base.Context.OverflowEvents {
		diff.OverflowEvents.Regressed = true
		reasons = append(reasons, fmt.Sprintf("context_overflow_events increased %d -> %d", base.Context.OverflowEvents, cur.Context.OverflowEvents))
	}

	diff.WindowPressure = makeDelta(float64(base.Context.WindowPressureEvents), float64(cur.Context.WindowPressureEvents), false)
	return diff, reasons
}

func makeDelta(base, cur float64, computePct bool) MetricDelta {
	d := MetricDelta{
		Available: true,
		Baseline:  base,
		Current:   cur,
		Delta:     cur - base,
	}
	if computePct && base > 0 {
		d.DeltaPct = ((cur - base) / base) * 100.0
	}
	return d
}
