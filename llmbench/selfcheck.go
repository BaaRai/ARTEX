package llmbench

import (
	"fmt"
	"time"

	"github.com/Autumn-27/artex/db"
)

// SelfCheckResult holds the reports produced by RunSelfCheck so CLI and unit
// tests can verify the entire offline pipeline without a live model or DB.
type SelfCheckResult struct {
	Baseline     Report
	Current      Report
	EmptyVerdict Report
}

// RunSelfCheck exercises the complete neutral benchmark pipeline offline:
//   - Token + cost accounting via db.UsageCostMicros
//   - Latency p50/p95 and TTFT p50/p95 aggregation
//   - Phase 3 tool-call wire format detection (openai_structured, qwen3_xml, jinja_json_xml)
//     and parse-error verification via agent.InspectOpenAIToolCallBody
//   - Window-pressure event counting
//   - Baseline-vs-current regression diff
//   - Strict INSUFFICIENT verdict enforcement on an empty sample set
func RunSelfCheck() (SelfCheckResult, error) {
	fixedTime := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	pricing := &db.LLMProfile{
		Name:               "self-check-local",
		PriceInputPerM:     0.50,
		PriceOutputPerM:    1.50,
		PriceCacheReadPerM: 0.10,
	}

	structuredResp := `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Lisbon\",\"unit\":\"celsius\"}"}}]}}]}`
	qwen3XMLResp := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call><function=convert_units><parameter=value>42</parameter><parameter=from_unit>km</parameter><parameter=to_unit>mi</parameter></function></tool_call>"}}]}`
	jinjaResp := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Porto\"}}</tool_call>"}}]}`
	plainResp := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"p95 latency is the 95th percentile response time."}}]}`

	baselineSamples := []Sample{
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 420, TTFTMs: 95, InputTokens: 2400, OutputTokens: 120, CacheRead: 1200, RawResponse: structuredResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 510, TTFTMs: 110, InputTokens: 3200, OutputTokens: 150, CacheRead: 1600, RawResponse: qwen3XMLResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 480, TTFTMs: 105, InputTokens: 2800, OutputTokens: 130, CacheRead: 1400, RawResponse: jinjaResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 390, TTFTMs: 85, InputTokens: 1800, OutputTokens: 90, CacheRead: 900, RawResponse: plainResp},
	}

	currentSamples := []Sample{
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 430, TTFTMs: 98, InputTokens: 2500, OutputTokens: 125, CacheRead: 1300, RawResponse: structuredResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 520, TTFTMs: 112, InputTokens: 3300, OutputTokens: 155, CacheRead: 1700, RawResponse: qwen3XMLResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 495, TTFTMs: 108, InputTokens: 112000, OutputTokens: 140, CacheRead: 60000, RawResponse: jinjaResp},
		{Model: "qwen3.8-27b-heretic", ProfileName: "local-a100", Status: "ok", LatencyMs: 405, TTFTMs: 90, InputTokens: 1900, OutputTokens: 95, CacheRead: 950, RawResponse: plainResp},
	}

	baseCfg := Config{
		Source:              "self-check:baseline",
		ContextWindowTokens: 128000,
		PressureThreshold:   0.85,
		PricingProfile:      pricing,
		Thresholds:          DefaultThresholds(),
		GeneratedAt:         fixedTime,
	}
	baseline := Aggregate(baselineSamples, baseCfg)

	curCfg := baseCfg
	curCfg.Source = "self-check"
	curCfg.Baseline = &baseline
	// Allow token increase on the high-context pressure sample during self-check
	// so self-check verifies PASS while still exercising window-pressure telemetry.
	curCfg.Thresholds.MaxTotalTokensRegressionPct = 2000.0
	current := Aggregate(currentSamples, curCfg)

	emptyRep := Aggregate(nil, Config{
		Source:      "self-check:empty",
		GeneratedAt: fixedTime,
	})

	if emptyRep.Verdict != VerdictInsufficient {
		return SelfCheckResult{}, fmt.Errorf("self-check invariant failed: empty run verdict=%s, want %s", emptyRep.Verdict, VerdictInsufficient)
	}
	if current.Verdict != VerdictPass {
		return SelfCheckResult{}, fmt.Errorf("self-check failed: current verdict=%s reasons=%v", current.Verdict, current.Reasons)
	}
	if current.ToolCalls.Attempted != 3 || current.ToolCalls.ParseErrors != 0 {
		return SelfCheckResult{}, fmt.Errorf("self-check tool-call check failed: attempted=%d errors=%d", current.ToolCalls.Attempted, current.ToolCalls.ParseErrors)
	}
	if current.Context.WindowPressureEvents != 1 {
		return SelfCheckResult{}, fmt.Errorf("self-check window-pressure check failed: got %d, want 1", current.Context.WindowPressureEvents)
	}
	if current.Regression == nil || !current.Regression.BaselineUsable {
		return SelfCheckResult{}, fmt.Errorf("self-check regression diff missing")
	}

	return SelfCheckResult{
		Baseline:     baseline,
		Current:      current,
		EmptyVerdict: emptyRep,
	}, nil
}
