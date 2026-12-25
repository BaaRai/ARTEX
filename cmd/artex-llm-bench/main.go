// Command artex-llm-bench is a strictly neutral LLM engineering-performance
// benchmark runner for ARTEX.
//
// It measures only LLM serving and loop telemetry:
//   - Tokens & optional USD cost (wired into db/llm_usage.go)
//   - Latency p50/p95/p99 and time-to-first-token (TTFT)
//   - Tool-call parse error rate & wire format breakdown (Phase 3 hooks)
//   - Context-overflow & window-pressure event counts
//
// Exit codes:
//
//	0 = PASS
//	1 = runtime / CLI error
//	2 = REGRESSION (engineering threshold or baseline regression failed)
//	3 = INSUFFICIENT (nothing measured — never a false PASS)
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmbench"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artex-llm-bench", flag.ContinueOnError)
	fs.SetOutput(stderr)

	selfCheck := fs.Bool("self-check", false, "Run offline deterministic self-check (no network or DB required)")
	mode := fs.String("mode", "db", "Telemetry source mode: db | probe | jsonl")

	// DB mode flags
	dsn := fs.String("dsn", os.Getenv("DATABASE_URL"), "Postgres DSN for --mode db (defaults to $DATABASE_URL)")
	taskID := fs.String("task-id", "", "Filter DB query by task_id")
	sinceStr := fs.String("since", "", "Filter DB query by RFC3339 timestamp or duration (e.g. 24h)")
	limit := fs.Int("limit", 0, "Maximum number of DB rows to read (0 = no limit)")

	// Probe mode flags
	baseURL := fs.String("base-url", os.Getenv("LLM_BASE_URL"), "OpenAI-compatible base URL for --mode probe (e.g. http://host:8000/v1)")
	apiKey := fs.String("api-key", os.Getenv("LLM_API_KEY"), "API key for --mode probe (defaults to $LLM_API_KEY)")
	probeRuns := fs.Int("runs", 3, "Number of neutral probe suite iterations for --mode probe")
	maxTokens := fs.Int("max-tokens", 256, "max_tokens per request in --mode probe")
	timeout := fs.Duration("timeout", 90*time.Second, "Per-request timeout for --mode probe")

	// JSONL mode flags
	inputPath := fs.String("input", "", "Path to JSONL telemetry file for --mode jsonl")

	// Shared metadata & pricing flags
	model := fs.String("model", os.Getenv("LLM_MODEL"), "Model name (required in --mode probe; optional filter/label in db/jsonl)")
	profile := fs.String("profile", "", "Profile name (optional filter/label)")
	ctxWindow := fs.Int64("context-window", 128000, "Context window size in tokens for window-pressure calculation (0 to disable)")
	pressureThreshold := fs.Float64("pressure-threshold", 0.85, "Context utilization fraction counted as window pressure (0..1)")
	priceIn := fs.Float64("price-input-per-m", 0, "Optional USD price per 1M fresh input tokens")
	priceOut := fs.Float64("price-output-per-m", 0, "Optional USD price per 1M output tokens")
	priceCacheRead := fs.Float64("price-cache-read-per-m", 0, "Optional USD price per 1M cache-read tokens")

	// Baseline & thresholds
	baselinePath := fs.String("baseline", "", "Path to a previous JSON report for baseline-vs-current regression view")
	th := llmbench.DefaultThresholds()
	fs.Float64Var(&th.MaxParseErrorRate, "max-parse-error-rate", th.MaxParseErrorRate, "Max acceptable tool-call parse error rate (0.02 = 2%)")
	fs.Float64Var(&th.MaxCallErrorRate, "max-call-error-rate", th.MaxCallErrorRate, "Max acceptable LLM call error rate (0.05 = 5%)")
	fs.IntVar(&th.MaxOverflowEvents, "max-overflow-events", th.MaxOverflowEvents, "Max acceptable context-overflow events")
	fs.Float64Var(&th.MaxLatencyP95RegressionPct, "max-latency-regression-pct", th.MaxLatencyP95RegressionPct, "Max allowed p95 latency regression % vs baseline")
	fs.Float64Var(&th.MaxTTFTP95RegressionPct, "max-ttft-regression-pct", th.MaxTTFTP95RegressionPct, "Max allowed p95 TTFT regression % vs baseline")
	fs.Float64Var(&th.MaxTotalTokensRegressionPct, "max-token-regression-pct", th.MaxTotalTokensRegressionPct, "Max allowed total tokens regression % vs baseline")

	// Output paths
	outJSON := fs.String("out-json", "", "Write JSON report to this path")
	outMD := fs.String("out-md", "", "Write Markdown report to this path")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if *selfCheck {
		res, err := llmbench.RunSelfCheck()
		if err != nil {
			fmt.Fprintf(stderr, "self-check failed: %v\n", err)
			return 1
		}
		if err := llmbench.WriteReportFiles(res.Current, *outJSON, *outMD); err != nil {
			fmt.Fprintf(stderr, "write self-check reports: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, llmbench.FormatMarkdown(res.Current))
		fmt.Fprintf(stdout, "Self-check OK: empty-run verdict verified as %s.\n", res.EmptyVerdict.Verdict)
		return 0
	}

	var baseline *llmbench.Report
	if *baselinePath != "" {
		b, err := llmbench.LoadReport(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "load baseline: %v\n", err)
			return 1
		}
		baseline = b
	}

	var pricing *db.LLMProfile
	if *priceIn > 0 || *priceOut > 0 || *priceCacheRead > 0 {
		pricing = &db.LLMProfile{
			Name:               *profile,
			PriceInputPerM:     *priceIn,
			PriceOutputPerM:    *priceOut,
			PriceCacheReadPerM: *priceCacheRead,
		}
	}

	ctx := context.Background()
	var samples []llmbench.Sample
	var err error
	sourceMode := strings.ToLower(strings.TrimSpace(*mode))

	switch sourceMode {
	case "db":
		if strings.TrimSpace(*dsn) == "" {
			fmt.Fprintf(stderr, "error: --dsn (or $DATABASE_URL) is required for --mode db\n")
			return 1
		}
		var since time.Time
		if *sinceStr != "" {
			since, err = parseSince(*sinceStr)
			if err != nil {
				fmt.Fprintf(stderr, "error: invalid --since %q: %v\n", *sinceStr, err)
				return 1
			}
		}
		samples, err = llmbench.LoadSamplesFromPostgres(ctx, *dsn, llmbench.DBQueryFilter{
			TaskID:      *taskID,
			Model:       *model,
			ProfileName: *profile,
			Since:       since,
			Limit:       *limit,
		})
	case "probe":
		samples, err = llmbench.RunProbe(ctx, llmbench.ProbeConfig{
			BaseURL:   *baseURL,
			APIKey:    *apiKey,
			Model:     *model,
			Runs:      *probeRuns,
			MaxTokens: *maxTokens,
			Timeout:   *timeout,
		})
	case "jsonl":
		if strings.TrimSpace(*inputPath) == "" {
			fmt.Fprintf(stderr, "error: --input is required for --mode jsonl\n")
			return 1
		}
		samples, err = llmbench.LoadSamplesFromJSONLFile(*inputPath)
	default:
		fmt.Fprintf(stderr, "error: unknown --mode %q (expected db, probe, or jsonl)\n", *mode)
		return 1
	}

	if err != nil {
		fmt.Fprintf(stderr, "benchmark collection failed: %v\n", err)
		return 1
	}

	rep := llmbench.Aggregate(samples, llmbench.Config{
		Source:              sourceMode,
		Model:               *model,
		ProfileName:         *profile,
		ContextWindowTokens: *ctxWindow,
		PressureThreshold:   *pressureThreshold,
		PricingProfile:      pricing,
		Thresholds:          th,
		Baseline:            baseline,
	})

	if err := llmbench.WriteReportFiles(rep, *outJSON, *outMD); err != nil {
		fmt.Fprintf(stderr, "write reports: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, llmbench.FormatMarkdown(rep))

	switch rep.Verdict {
	case llmbench.VerdictPass:
		return 0
	case llmbench.VerdictRegression:
		return 2
	default:
		return 3
	}
}

func parseSince(raw string) (time.Time, error) {
	if d, err := time.ParseDuration(raw); err == nil {
		return time.Now().UTC().Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("expected Go duration (e.g. 24h) or RFC3339 timestamp")
}
