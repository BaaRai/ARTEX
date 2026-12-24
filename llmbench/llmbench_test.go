package llmbench

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestAggregateInsufficientOnEmptyOrUnmeasured(t *testing.T) {
	empty := Aggregate(nil, Config{Source: "db"})
	if empty.Verdict != VerdictInsufficient {
		t.Fatalf("empty verdict = %s, want %s", empty.Verdict, VerdictInsufficient)
	}

	noLatency := Aggregate([]Sample{{Status: "ok", InputTokens: 100, LatencyMs: 0}}, Config{Source: "db"})
	if noLatency.Verdict != VerdictInsufficient {
		t.Fatalf("no-latency verdict = %s, want %s", noLatency.Verdict, VerdictInsufficient)
	}
}

func TestAggregateTokensCostLatencyToolCallsAndContext(t *testing.T) {
	validQwen := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call><function=get_weather><parameter=city>Lisbon</parameter></function></tool_call>"}}]}`
	validJinja := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call>{\"name\":\"convert_units\",\"arguments\":{\"value\":10}}</tool_call>"}}]}`
	brokenJinja := `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"<tool_call>{\"name\":\"convert_units\",\"arguments\":{broken</tool_call>"}}]}`

	usageSample := SampleFromLLMUsage(db.LLMUsage{
		TaskID:       "t1",
		Worker:       "planner",
		Model:        "qwen3.8-27b-heretic",
		ProfileName:  "colab-a100",
		LatencyMs:    200,
		InputTokens:  1000,
		OutputTokens: 200,
		CacheRead:    500,
		Status:       "ok",
	})
	usageSample.TTFTMs = 50
	usageSample.RawResponse = validQwen

	samples := []Sample{
		usageSample,
		{
			Model:        "qwen3.8-27b-heretic",
			ProfileName:  "colab-a100",
			Status:       "ok",
			LatencyMs:    400,
			TTFTMs:       100,
			InputTokens:  110000, // >= 85% of 128000 -> window pressure
			OutputTokens: 300,
			RawResponse:  validJinja,
		},
		{
			Model:        "qwen3.8-27b-heretic",
			ProfileName:  "colab-a100",
			Status:       "error",
			LatencyMs:    600,
			InputTokens:  130000,
			OutputTokens: 0,
			ErrorText:    "HTTP 400: maximum context length exceeded",
			RawResponse:  brokenJinja,
		},
	}

	pricing := &db.LLMProfile{
		Name:               "colab-a100",
		PriceInputPerM:     1.0,
		PriceOutputPerM:    2.0,
		PriceCacheReadPerM: 0.2,
	}

	rep := Aggregate(samples, Config{
		Source:              "jsonl",
		ContextWindowTokens: 128000,
		PressureThreshold:   0.85,
		PricingProfile:      pricing,
		Thresholds:          DefaultThresholds(),
	})

	if rep.Verdict != VerdictRegression {
		t.Fatalf("verdict = %s, want %s (reasons=%v)", rep.Verdict, VerdictRegression, rep.Reasons)
	}
	if rep.Tokens.TotalTokens != 241500 {
		t.Fatalf("total_tokens = %d, want 241500", rep.Tokens.TotalTokens)
	}
	if !rep.Tokens.CostPriced || rep.Tokens.CostMicros <= 0 {
		t.Fatalf("expected positive priced cost, got priced=%v micros=%d", rep.Tokens.CostPriced, rep.Tokens.CostMicros)
	}
	if !rep.Latency.Measured || rep.Latency.P50Ms != 400 {
		t.Fatalf("latency p50 = %.1f, want 400.0", rep.Latency.P50Ms)
	}
	if !rep.TTFT.Measured || rep.TTFT.Count != 2 || rep.TTFT.P50Ms != 75 {
		t.Fatalf("ttft stats unexpected: %+v", rep.TTFT)
	}
	if !rep.ToolCalls.Measured || rep.ToolCalls.Attempted != 3 || rep.ToolCalls.ParseErrors != 1 {
		t.Fatalf("tool calls unexpected: %+v", rep.ToolCalls)
	}
	if rep.ToolCalls.FormatCounts["qwen3_xml"] != 1 || rep.ToolCalls.FormatCounts["jinja_json_xml"] != 2 {
		t.Fatalf("format counts unexpected: %+v", rep.ToolCalls.FormatCounts)
	}
	if rep.Context.OverflowEvents != 1 {
		t.Fatalf("overflow events = %d, want 1", rep.Context.OverflowEvents)
	}
	if rep.Context.WindowPressureEvents != 2 {
		t.Fatalf("window pressure events = %d, want 2", rep.Context.WindowPressureEvents)
	}
}

func TestBaselineRegressionAndReportRoundTrip(t *testing.T) {
	baseSamples := []Sample{
		{Model: "m", Status: "ok", LatencyMs: 100, TTFTMs: 20, InputTokens: 500, OutputTokens: 100},
		{Model: "m", Status: "ok", LatencyMs: 120, TTFTMs: 25, InputTokens: 500, OutputTokens: 100},
	}
	curSamples := []Sample{
		{Model: "m", Status: "ok", LatencyMs: 200, TTFTMs: 50, InputTokens: 500, OutputTokens: 100},
		{Model: "m", Status: "ok", LatencyMs: 240, TTFTMs: 60, InputTokens: 500, OutputTokens: 100},
	}

	baseRep := Aggregate(baseSamples, Config{Source: "probe"})
	if baseRep.Verdict != VerdictPass {
		t.Fatalf("baseline verdict = %s, want PASS", baseRep.Verdict)
	}

	dir := t.TempDir()
	baseJSON := filepath.Join(dir, "base.json")
	curJSON := filepath.Join(dir, "cur.json")
	curMD := filepath.Join(dir, "cur.md")

	if err := WriteReportFiles(baseRep, baseJSON, ""); err != nil {
		t.Fatalf("write baseline: %v", err)
	}
	loadedBase, err := LoadReport(baseJSON)
	if err != nil {
		t.Fatalf("load baseline: %v", err)
	}

	curRep := Aggregate(curSamples, Config{
		Source:   "probe",
		Baseline: loadedBase,
	})
	if curRep.Verdict != VerdictRegression {
		t.Fatalf("current verdict = %s, want REGRESSION", curRep.Verdict)
	}
	if curRep.Regression == nil || !curRep.Regression.LatencyP95Ms.Regressed || !curRep.Regression.TTFTP95Ms.Regressed {
		t.Fatalf("expected latency & TTFT p95 regression flags, got %+v", curRep.Regression)
	}

	if err := WriteReportFiles(curRep, curJSON, curMD); err != nil {
		t.Fatalf("write current reports: %v", err)
	}
	md := FormatMarkdown(curRep)
	if !strings.Contains(md, "Baseline vs Current Regression View") || !strings.Contains(md, "REGRESSION") {
		t.Fatalf("markdown missing regression section:\n%s", md)
	}
}

func TestRunProbeAgainstLocalSSEServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\\\"Lisbon\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(5 * time.Millisecond)
		fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":35}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	samples, err := RunProbe(context.Background(), ProbeConfig{
		BaseURL: srv.URL + "/v1",
		Model:   "test-local-model",
		Runs:    1,
	})
	if err != nil {
		t.Fatalf("RunProbe failed: %v", err)
	}
	if len(samples) != 3 {
		t.Fatalf("len(samples) = %d, want 3", len(samples))
	}
	rep := Aggregate(samples, Config{Source: "probe", ContextWindowTokens: 128000})
	if rep.Verdict != VerdictPass {
		t.Fatalf("probe verdict = %s, reasons=%v", rep.Verdict, rep.Reasons)
	}
	if !rep.TTFT.Measured || rep.TTFT.Count != 3 {
		t.Fatalf("expected 3 TTFT samples, got %+v", rep.TTFT)
	}
	if !rep.ToolCalls.Measured || rep.ToolCalls.Attempted != 3 || rep.ToolCalls.ParseErrors != 0 {
		t.Fatalf("expected 3 valid tool calls, got %+v", rep.ToolCalls)
	}
	if rep.Tokens.TotalTokens != 3*(120+35) {
		t.Fatalf("total tokens = %d, want %d", rep.Tokens.TotalTokens, 3*(120+35))
	}
}

func TestRunSelfCheck(t *testing.T) {
	res, err := RunSelfCheck()
	if err != nil {
		t.Fatalf("RunSelfCheck failed: %v", err)
	}
	if res.Current.Verdict != VerdictPass {
		t.Fatalf("current verdict = %s, want PASS", res.Current.Verdict)
	}
	if res.EmptyVerdict.Verdict != VerdictInsufficient {
		t.Fatalf("empty verdict = %s, want INSUFFICIENT", res.EmptyVerdict.Verdict)
	}
}
