// Package llmbench implements a strictly neutral LLM engineering-performance
// benchmarking harness for ARTEX.
//
// Scope boundary: this package measures only LLM serving and loop engineering
// telemetry (tokens/cost via db/llm_usage.go, latency p50/p95 and TTFT,
// tool-call parse error rate via Phase 3 hooks, and context-overflow /
// window-pressure event counts). It intentionally contains zero task-outcome
// or exploitation scoring.
package llmbench

import (
	"time"

	"github.com/Autumn-27/artex/db"
)

// Verdict is the engineering-gate outcome of a benchmark run.
type Verdict string

const (
	// VerdictPass indicates that real telemetry was measured and all engineering
	// thresholds (and optional baseline regression checks) passed.
	VerdictPass Verdict = "PASS"
	// VerdictRegression indicates that real telemetry was measured and at least
	// one engineering threshold or baseline regression check failed.
	VerdictRegression Verdict = "REGRESSION"
	// VerdictInsufficient indicates that nothing (or not enough telemetry) was
	// actually measured. A run with zero calls or zero latency samples must
	// always report INSUFFICIENT, never a false PASS.
	VerdictInsufficient Verdict = "INSUFFICIENT"
)

// Sample is one neutral LLM-call telemetry observation, normalized from either
// ARTEX's Postgres tables (llm_usage / llm_records / llm_context), a live
// OpenAI-compatible streaming probe, or an offline JSONL file.
type Sample struct {
	Timestamp    time.Time `json:"timestamp,omitempty"`
	TaskID       string    `json:"task_id,omitempty"`
	Worker       string    `json:"worker,omitempty"`
	Model        string    `json:"model,omitempty"`
	ProfileName  string    `json:"profile_name,omitempty"`
	Status       string    `json:"status"` // "ok" | "error"
	LatencyMs    float64   `json:"latency_ms"`
	TTFTMs       float64   `json:"ttft_ms,omitempty"` // 0 when not measured
	InputTokens  int64     `json:"input_tokens"`
	OutputTokens int64     `json:"output_tokens"`
	CacheRead    int64     `json:"cache_read,omitempty"`
	CacheWrite   int64     `json:"cache_write,omitempty"`
	ErrorText    string    `json:"error_text,omitempty"`
	RawResponse  string    `json:"raw_response,omitempty"`
}

// SampleFromLLMUsage converts a db.LLMUsage row (db/llm_usage.go) into a Sample.
func SampleFromLLMUsage(u db.LLMUsage) Sample {
	status := u.Status
	if status == "" {
		status = "ok"
	}
	return Sample{
		TaskID:       u.TaskID,
		Worker:       u.Worker,
		Model:        u.Model,
		ProfileName:  u.ProfileName,
		Status:       status,
		LatencyMs:    float64(u.LatencyMs),
		InputTokens:  int64(u.InputTokens),
		OutputTokens: int64(u.OutputTokens),
		CacheRead:    int64(u.CacheRead),
		CacheWrite:   int64(u.CacheWrite),
	}
}

// Thresholds defines the neutral engineering-performance gate limits.
type Thresholds struct {
	// MaxParseErrorRate is the maximum acceptable tool-call parse error rate
	// (0.02 = 2%, matching Phase 3's <2% target).
	MaxParseErrorRate float64 `json:"max_parse_error_rate"`
	// MaxCallErrorRate is the maximum acceptable LLM call error rate (0.05 = 5%).
	MaxCallErrorRate float64 `json:"max_call_error_rate"`
	// MaxOverflowEvents is the maximum acceptable context-overflow error count.
	MaxOverflowEvents int `json:"max_overflow_events"`
	// MaxLatencyP95RegressionPct is the max allowed % increase in p95 latency vs baseline.
	MaxLatencyP95RegressionPct float64 `json:"max_latency_p95_regression_pct"`
	// MaxTTFTP95RegressionPct is the max allowed % increase in p95 TTFT vs baseline.
	MaxTTFTP95RegressionPct float64 `json:"max_ttft_p95_regression_pct"`
	// MaxTotalTokensRegressionPct is the max allowed % increase in total tokens vs baseline.
	MaxTotalTokensRegressionPct float64 `json:"max_total_tokens_regression_pct"`
	// MaxParseErrorDelta is the max allowed absolute increase in tool-call parse error rate vs baseline.
	MaxParseErrorDelta float64 `json:"max_parse_error_delta"`
}

// DefaultThresholds returns conservative neutral engineering defaults.
func DefaultThresholds() Thresholds {
	return Thresholds{
		MaxParseErrorRate:           0.02,
		MaxCallErrorRate:            0.05,
		MaxOverflowEvents:           0,
		MaxLatencyP95RegressionPct:  25.0,
		MaxTTFTP95RegressionPct:     25.0,
		MaxTotalTokensRegressionPct: 25.0,
		MaxParseErrorDelta:          0.01,
	}
}

// Config controls how Aggregate computes metrics and evaluates the verdict.
type Config struct {
	Source              string         // "db", "probe", "jsonl", "self-check"
	Model               string         // optional label override
	ProfileName         string         // optional label override
	ContextWindowTokens int64          // e.g. 128000; 0 disables utilization % / window-pressure threshold
	PressureThreshold   float64        // fraction of ContextWindowTokens (default 0.85)
	PricingProfile      *db.LLMProfile // optional pricing from db.LLMProfile for db.UsageCostMicros
	Thresholds          Thresholds
	Baseline            *Report
	GeneratedAt         time.Time
}

// LatencyStats summarizes millisecond latency distributions.
type LatencyStats struct {
	Measured bool    `json:"measured"`
	Count    int     `json:"count"`
	MinMs    float64 `json:"min_ms"`
	MeanMs   float64 `json:"mean_ms"`
	P50Ms    float64 `json:"p50_ms"`
	P95Ms    float64 `json:"p95_ms"`
	P99Ms    float64 `json:"p99_ms"`
	MaxMs    float64 `json:"max_ms"`
}

// TokenSummary aggregates token accounting and optional USD cost via db.UsageCostMicros.
type TokenSummary struct {
	TotalInputTokens  int64   `json:"total_input_tokens"`
	TotalOutputTokens int64   `json:"total_output_tokens"`
	TotalTokens       int64   `json:"total_tokens"`
	TotalCacheRead    int64   `json:"total_cache_read"`
	TotalCacheWrite   int64   `json:"total_cache_write"`
	CacheHitRatio     float64 `json:"cache_hit_ratio"`
	AvgTokensPerCall  float64 `json:"avg_tokens_per_call"`
	CostPriced        bool    `json:"cost_priced"`
	CostMicros        int64   `json:"cost_micros"`
	CostUSD           float64 `json:"cost_usd"`
}

// ToolCallSummary aggregates wire tool-call format detection (llmrec.DetectToolCallFormatFromBody)
// and parse error rates (agent.InspectOpenAIToolCallBody).
type ToolCallSummary struct {
	Measured       bool           `json:"measured"`
	InspectedCalls int            `json:"inspected_calls"`
	Attempted      int            `json:"attempted"`
	Parsed         int            `json:"parsed"`
	Repaired       int            `json:"repaired"`
	ParseErrors    int            `json:"parse_errors"`
	ParseErrorRate float64        `json:"parse_error_rate"`
	FormatCounts   map[string]int `json:"format_counts"`
	ErrorSamples   []string       `json:"error_samples,omitempty"`
}

// ContextSummary aggregates neutral context-overflow errors and window-pressure events.
type ContextSummary struct {
	ContextWindowTokens  int64   `json:"context_window_tokens"`
	PressureThreshold    float64 `json:"pressure_threshold"`
	OverflowEvents       int     `json:"overflow_events"`
	WindowPressureEvents int     `json:"window_pressure_events"`
	PeakInputTokens      int64   `json:"peak_input_tokens"`
	PeakUtilizationPct   float64 `json:"peak_utilization_pct"`
}

// MetricDelta captures baseline-vs-current change for one scalar metric.
type MetricDelta struct {
	Available bool    `json:"available"`
	Baseline  float64 `json:"baseline"`
	Current   float64 `json:"current"`
	Delta     float64 `json:"delta"`
	DeltaPct  float64 `json:"delta_pct"`
	Regressed bool    `json:"regressed"`
}

// RegressionDiff compares the current report against a baseline report.
type RegressionDiff struct {
	BaselineSource     string      `json:"baseline_source,omitempty"`
	BaselineGenerated  string      `json:"baseline_generated_at,omitempty"`
	BaselineUsable     bool        `json:"baseline_usable"`
	TotalTokens        MetricDelta `json:"total_tokens"`
	LatencyP50Ms       MetricDelta `json:"latency_p50_ms"`
	LatencyP95Ms       MetricDelta `json:"latency_p95_ms"`
	TTFTP50Ms          MetricDelta `json:"ttft_p50_ms"`
	TTFTP95Ms          MetricDelta `json:"ttft_p95_ms"`
	ToolCallParseError MetricDelta `json:"tool_call_parse_error_rate"`
	OverflowEvents     MetricDelta `json:"overflow_events"`
	WindowPressure     MetricDelta `json:"window_pressure_events"`
}

// Report is the complete neutral engineering benchmark output.
type Report struct {
	SchemaVersion string          `json:"schema_version"`
	GeneratedAt   string          `json:"generated_at"`
	Source        string          `json:"source"`
	Model         string          `json:"model,omitempty"`
	ProfileName   string          `json:"profile_name,omitempty"`
	Verdict       Verdict         `json:"verdict"`
	Reasons       []string        `json:"reasons,omitempty"`
	TotalCalls    int             `json:"total_calls"`
	OKCalls       int             `json:"ok_calls"`
	ErrorCalls    int             `json:"error_calls"`
	CallErrorRate float64         `json:"call_error_rate"`
	Tokens        TokenSummary    `json:"tokens"`
	Latency       LatencyStats    `json:"latency"`
	TTFT          LatencyStats    `json:"ttft"`
	ToolCalls     ToolCallSummary `json:"tool_calls"`
	Context       ContextSummary  `json:"context"`
	Thresholds    Thresholds      `json:"thresholds"`
	Regression    *RegressionDiff `json:"regression,omitempty"`
}
