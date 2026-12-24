package llmbench

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadReport reads a previously written JSON benchmark report (for --baseline).
func LoadReport(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline %s: %w", path, err)
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	return &rep, nil
}

// MarshalJSONReport formats rep as indented JSON with a trailing newline.
func MarshalJSONReport(rep Report) ([]byte, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteReportFiles writes the JSON and/or Markdown report files, creating parent
// directories as needed. Empty paths are skipped.
func WriteReportFiles(rep Report, jsonPath, mdPath string) error {
	if jsonPath != "" {
		if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
			return fmt.Errorf("mkdir for json report: %w", err)
		}
		b, err := MarshalJSONReport(rep)
		if err != nil {
			return fmt.Errorf("marshal json report: %w", err)
		}
		if err := os.WriteFile(jsonPath, b, 0o644); err != nil {
			return fmt.Errorf("write json report: %w", err)
		}
	}
	if mdPath != "" {
		if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
			return fmt.Errorf("mkdir for md report: %w", err)
		}
		md := FormatMarkdown(rep)
		if err := os.WriteFile(mdPath, []byte(md), 0o644); err != nil {
			return fmt.Errorf("write md report: %w", err)
		}
	}
	return nil
}

// FormatMarkdown renders rep as a comparable, neutral Markdown engineering report.
func FormatMarkdown(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ARTEX Neutral LLM Engineering Benchmark\n\n")
	fmt.Fprintf(&b, "- **Verdict:** `%s`\n", rep.Verdict)
	fmt.Fprintf(&b, "- **Schema:** `%s`\n", rep.SchemaVersion)
	fmt.Fprintf(&b, "- **Generated at (UTC):** %s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **Source:** `%s`\n", rep.Source)
	if rep.Model != "" {
		fmt.Fprintf(&b, "- **Model:** `%s`\n", rep.Model)
	}
	if rep.ProfileName != "" {
		fmt.Fprintf(&b, "- **Profile:** `%s`\n", rep.ProfileName)
	}
	fmt.Fprintf(&b, "\n")

	if rep.Verdict == VerdictInsufficient {
		fmt.Fprintf(&b, "> **INSUFFICIENT DATA:** Nothing (or insufficient telemetry) was measured. This run is **not** a PASS.\n\n")
	}
	if len(rep.Reasons) > 0 {
		fmt.Fprintf(&b, "## Gate Notes\n\n")
		for _, r := range rep.Reasons {
			fmt.Fprintf(&b, "- %s\n", r)
		}
		fmt.Fprintf(&b, "\n")
	}

	fmt.Fprintf(&b, "## Summary Metrics\n\n")
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Total calls (ok / error) | %d (%d / %d, %.2f%% error) |\n", rep.TotalCalls, rep.OKCalls, rep.ErrorCalls, rep.CallErrorRate*100)
	fmt.Fprintf(&b, "| Total tokens (in / out) | %d (%d / %d) |\n", rep.Tokens.TotalTokens, rep.Tokens.TotalInputTokens, rep.Tokens.TotalOutputTokens)
	fmt.Fprintf(&b, "| Avg tokens / call | %.1f |\n", rep.Tokens.AvgTokensPerCall)
	fmt.Fprintf(&b, "| Cache read / write | %d / %d (%.1f%% hit) |\n", rep.Tokens.TotalCacheRead, rep.Tokens.TotalCacheWrite, rep.Tokens.CacheHitRatio*100)
	if rep.Tokens.CostPriced {
		fmt.Fprintf(&b, "| Estimated cost (USD) | $%.6f |\n", rep.Tokens.CostUSD)
	} else {
		fmt.Fprintf(&b, "| Estimated cost (USD) | unpriced (no profile rates set) |\n")
	}
	if rep.Latency.Measured {
		fmt.Fprintf(&b, "| Latency p50 / p95 / p99 | %.1f ms / %.1f ms / %.1f ms (mean %.1f ms, n=%d) |\n",
			rep.Latency.P50Ms, rep.Latency.P95Ms, rep.Latency.P99Ms, rep.Latency.MeanMs, rep.Latency.Count)
	} else {
		fmt.Fprintf(&b, "| Latency p50 / p95 / p99 | *not measured* |\n")
	}
	if rep.TTFT.Measured {
		fmt.Fprintf(&b, "| TTFT p50 / p95 | %.1f ms / %.1f ms (mean %.1f ms, n=%d) |\n",
			rep.TTFT.P50Ms, rep.TTFT.P95Ms, rep.TTFT.MeanMs, rep.TTFT.Count)
	} else {
		fmt.Fprintf(&b, "| TTFT p50 / p95 | *not measured* |\n")
	}
	if rep.ToolCalls.Measured {
		fmt.Fprintf(&b, "| Tool-call parse error rate | %.2f%% (%d errors / %d attempted, %d repaired) |\n",
			rep.ToolCalls.ParseErrorRate*100, rep.ToolCalls.ParseErrors, rep.ToolCalls.Attempted, rep.ToolCalls.Repaired)
	} else {
		fmt.Fprintf(&b, "| Tool-call parse error rate | *not measured* (inspected %d raw responses) |\n", rep.ToolCalls.InspectedCalls)
	}
	fmt.Fprintf(&b, "| Context-overflow events | %d |\n", rep.Context.OverflowEvents)
	if rep.Context.ContextWindowTokens > 0 {
		fmt.Fprintf(&b, "| Window-pressure events (>=%.0f%% of %d) | %d (peak %d tok, %.1f%%) |\n",
			rep.Context.PressureThreshold*100, rep.Context.ContextWindowTokens,
			rep.Context.WindowPressureEvents, rep.Context.PeakInputTokens, rep.Context.PeakUtilizationPct)
	} else {
		fmt.Fprintf(&b, "| Window-pressure events | %d (window size unset; peak %d input tok) |\n",
			rep.Context.WindowPressureEvents, rep.Context.PeakInputTokens)
	}
	fmt.Fprintf(&b, "\n")

	if len(rep.ToolCalls.FormatCounts) > 0 {
		fmt.Fprintf(&b, "## Wire Tool-Call Formats (Phase 3 Detector)\n\n")
		fmt.Fprintf(&b, "| Format | Responses |\n|---|---|\n")
		keys := make([]string, 0, len(rep.ToolCalls.FormatCounts))
		for k := range rep.ToolCalls.FormatCounts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "| `%s` | %d |\n", k, rep.ToolCalls.FormatCounts[k])
		}
		if len(rep.ToolCalls.ErrorSamples) > 0 {
			fmt.Fprintf(&b, "\nSample parse errors: `%s`\n", strings.Join(rep.ToolCalls.ErrorSamples, "`, `"))
		}
		fmt.Fprintf(&b, "\n")
	}

	if rep.Regression != nil {
		fmt.Fprintf(&b, "## Baseline vs Current Regression View\n\n")
		if !rep.Regression.BaselineUsable {
			fmt.Fprintf(&b, "*Baseline report was empty or INSUFFICIENT; regression deltas skipped.*\n\n")
		} else {
			fmt.Fprintf(&b, "| Metric | Baseline | Current | Delta | Status |\n|---|---|---|---|---|\n")
			writeDeltaRow(&b, "Total tokens", rep.Regression.TotalTokens, "%.0f", true)
			writeDeltaRow(&b, "Latency p50 (ms)", rep.Regression.LatencyP50Ms, "%.1f", true)
			writeDeltaRow(&b, "Latency p95 (ms)", rep.Regression.LatencyP95Ms, "%.1f", true)
			writeDeltaRow(&b, "TTFT p50 (ms)", rep.Regression.TTFTP50Ms, "%.1f", true)
			writeDeltaRow(&b, "TTFT p95 (ms)", rep.Regression.TTFTP95Ms, "%.1f", true)
			writeDeltaRowPctPoints(&b, "Tool-call parse error rate", rep.Regression.ToolCallParseError)
			writeDeltaRow(&b, "Context-overflow events", rep.Regression.OverflowEvents, "%.0f", false)
			writeDeltaRow(&b, "Window-pressure events", rep.Regression.WindowPressure, "%.0f", false)
			fmt.Fprintf(&b, "\n")
		}
	}

	return b.String()
}

func writeDeltaRow(b *strings.Builder, label string, d MetricDelta, numFmt string, showPct bool) {
	if !d.Available {
		fmt.Fprintf(b, "| %s | - | - | *n/a* | - |\n", label)
		return
	}
	status := "OK"
	if d.Regressed {
		status = "REGRESSION"
	}
	deltaStr := fmt.Sprintf("%+"+numFmt[1:], d.Delta)
	if showPct {
		deltaStr = fmt.Sprintf("%s (%+.1f%%)", deltaStr, d.DeltaPct)
	}
	fmt.Fprintf(b, "| %s | "+numFmt+" | "+numFmt+" | %s | %s |\n", label, d.Baseline, d.Current, deltaStr, status)
}

func writeDeltaRowPctPoints(b *strings.Builder, label string, d MetricDelta) {
	if !d.Available {
		fmt.Fprintf(b, "| %s | - | - | *n/a* | - |\n", label)
		return
	}
	status := "OK"
	if d.Regressed {
		status = "REGRESSION"
	}
	fmt.Fprintf(b, "| %s | %.2f%% | %.2f%% | %+.2fpp | %s |\n",
		label, d.Baseline*100, d.Current*100, d.Delta*100, status)
}
