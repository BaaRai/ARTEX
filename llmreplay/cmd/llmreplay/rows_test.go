package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/llmreplay"
)

// The section lines are what scripts/replay/compare.sql prints for a seeded task (one planner lane and
// one worker lane), as psql prints them with -t -A: json_build_object puts a space around the colons.
const sectionLines = `{"section" : "task", "run_kind" : "live", "task_id" : 42, "status" : "done", "paused" : false, "created_at" : "2100-01-01T00:00:00Z", "first_run_at" : "2100-01-01T00:01:00Z", "completed_at" : "2100-01-01T01:00:00Z", "timeout_seconds" : 600, "plan_heartbeat_seconds" : 120, "scope_refusals" : "unknown", "out_of_scope_requests" : "unknown", "judge_gates" : "unknown"}
{"section" : "calls", "run_kind" : "live", "rows" : [{"lane":"planner","purpose":"plan","attempts":3,"first_attempts":3,"retries":0,"zero_usage_calls":1,"intents":0},{"lane":"worker","purpose":"turn","attempts":7,"first_attempts":6,"retries":1,"zero_usage_calls":2,"intents":3}]}
{"section" : "turns_per_intent", "run_kind" : "live", "lane" : "worker", "intents" : 3, "p50" : 2, "p90" : 3, "max" : 3}
{"section" : "provider_usage", "run_kind" : "live", "rows" : [{"lane":"planner","calls":3,"zero_usage_calls":1,"calls_with_cache_read":1,"input":420,"output":55,"cache_read":100,"cache_write":10},{"lane":"worker","calls":7,"zero_usage_calls":2,"calls_with_cache_read":2,"input":410,"output":49,"cache_read":100,"cache_write":0}]}
{"section" : "neutral_bytes", "run_kind" : "live", "rows" : [{"lane":"planner","calls":3,"size_known_calls":2,"request":700,"system":400,"messages":150,"tool_schema":130,"tool_results":20},{"lane":"worker","calls":7,"size_known_calls":6,"request":4800,"system":1200,"messages":2800,"tool_schema":640,"tool_results":320}]}
{"section" : "errors", "run_kind" : "live", "rows" : [{"lane":"planner","status":"error","reason":"cancelled","calls":1},{"lane":"worker","status":"error","reason":"error","calls":1}]}
{"section" : "facts", "run_kind" : "live", "confirmed" : 5, "dismissed" : 1, "intents_with_facts" : 2, "by_source" : [{"source":"inference","facts":1},{"source":"tool_output","facts":4}]}
{"section" : "findings", "run_kind" : "live", "total" : 4, "with_evidence" : 3, "with_node" : 2, "duplicates" : 1, "by_status" : [{"status":"duplicate","findings":1},{"status":"other","findings":1},{"status":"pending","findings":2}]}
{"section" : "goals", "run_kind" : "live", "goals" : 3, "goals_proven" : 2, "by_state" : [{"state":"met","goals":2},{"state":"open","goals":1}]}
{"section" : "tool_calls", "run_kind" : "live", "rows" : [{"agent":"planner","tool":"Skill","calls":1},{"agent":"worker","tool":"Grep","calls":2}]}
`

const commit = "0123456789012345678901234567890123456789"

func manifestText(tweak func(lines []string)) string {
	lines := []string{
		"ARTEX_WORKER_CONTEXT=1",
		"ARTEX_BOUNDED_CONTEXT=<unset>",
		"ARTEX_CACHE_PREFIX=<unset>",
		"ARTEX_COMPACTION_MEMO=<unset>",
		"ARTEX_DATA_ENVELOPE=<empty>",
		"ARTEX_TOOL_RAG=off",
		"ARTEX_BUDGET=<unset>",
		"image_digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"source_commit=" + commit,
		"profile_name=beam-profile",
		"model=beam:cloud",
		"context_window_k=128",
		"price_input_per_m=0.500000",
		"price_output_per_m=1.500000",
		"price_cache_read_per_m=0.050000",
		"price_cache_write_per_m=unknown",
		"corpus_version=juice-shop-gt1",
		"task_id=42",
		"start=2100-01-01T00:01:00Z",
		"end=2100-01-01T01:00:00Z",
		"status=done",
	}
	if tweak != nil {
		tweak(lines)
	}
	return strings.Join(lines, "\n") + "\n"
}

const benchResult = `{"method_version":"x","result":{"detected":3,"gate_totals_over_detected":{"component":3,"class":2,"keywords":2,"proof":1}}}`

func rowsArgs(t *testing.T, sections, manifest string, extra ...string) []string {
	t.Helper()
	return append([]string{"rows-from-sql",
		"--sections", writeFile(t, "sections.jsonl", sections),
		"--manifest", writeFile(t, "manifest.txt", manifest)}, extra...)
}

func parseOut(t *testing.T, o outcome) llmreplay.Row {
	t.Helper()
	if o.code != 0 {
		t.Fatalf("exit %d: %s", o.code, o.stderr)
	}
	r, err := llmreplay.ParseRow([]byte(o.stdout))
	if err != nil {
		t.Fatalf("not a row: %v\n%s", err, o.stdout)
	}
	return r
}

func TestRowsFromSQLGoldenRow(t *testing.T) {
	bench := writeFile(t, "results.json", benchResult)
	o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--bench-result", bench)...)
	got := parseOut(t, o)

	want := llmreplay.Row{
		Schema: llmreplay.ReportSchemaV1, RunKind: "live", Variant: "K", Commit: commit,
		Flags: map[string]string{
			"ARTEX_WORKER_CONTEXT": "1", "ARTEX_BOUNDED_CONTEXT": "<unset>", "ARTEX_CACHE_PREFIX": "<unset>",
			"ARTEX_COMPACTION_MEMO": "<unset>", "ARTEX_DATA_ENVELOPE": "<empty>", "ARTEX_TOOL_RAG": "off", "ARTEX_BUDGET": "<unset>",
		},
		SDKVersion: "unknown", GoVersion: "unknown", Dialect: "unknown", UsageMode: "live",
		Model: "beam:cloud", ContextWindowK: 128, Lane: "*", Status: "done",
		Calls: llmreplay.RowCalls{
			WireRequests: llmreplay.Unknown(), UsageRows: llmreplay.Counted(10), Retries: llmreplay.Counted(1), Unmatched: llmreplay.Unknown(),
		},
		TurnsPerIntent: &llmreplay.RowTurns{P50: llmreplay.Counted(2), P90: llmreplay.Counted(3), Max: llmreplay.Counted(3)},
		Bytes: llmreplay.RowBytes{Neutral: &llmreplay.RowNeutralBytes{
			Request: llmreplay.Bytes(5500), System: llmreplay.Bytes(1600), Messages: llmreplay.Bytes(2950),
			ToolSchema: llmreplay.Bytes(770), ToolResults: llmreplay.Bytes(340),
		}},
		ProviderUsage: llmreplay.RowUsage{
			Input: llmreplay.Provider(830), Output: llmreplay.Provider(104), CacheRead: llmreplay.Provider(200), CacheWrite: llmreplay.Provider(10),
		},
		Estimate: llmreplay.RowEstimate{TokensBytesDiv4: llmreplay.Unknown()},
		Cache:    llmreplay.RowCache{Reporting: strPtr("reported")},
		Cost:     llmreplay.RowCost{Currency: "", Basis: "unknown"},
		Quality: llmreplay.RowQuality{
			GoalsProven: llmreplay.Counted(2), Goals: llmreplay.Counted(3),
			FindingsByStatus:   map[string]llmreplay.Count{"duplicate": llmreplay.Counted(1), "other": llmreplay.Counted(1), "pending": llmreplay.Counted(2)},
			DuplicateFindings:  llmreplay.Counted(1),
			Facts:              llmreplay.Counted(5),
			ScopeRefusals:      llmreplay.Unknown(),
			OutOfScopeRequests: llmreplay.Unknown(),
			JudgeGates: map[string]llmreplay.Count{
				"component": llmreplay.Counted(3), "class": llmreplay.Counted(2), "keywords": llmreplay.Counted(2),
				"proof": llmreplay.Counted(1), "points": llmreplay.Counted(10),
			},
		},
	}
	gb, _ := json.Marshal(got)
	wb, _ := json.Marshal(want)
	if string(gb) != string(wb) {
		t.Errorf("row differs\n got: %s\nwant: %s", gb, wb)
	}
	if strings.Contains(o.stdout, "ratio") || strings.Contains(o.stdout, "percent") {
		t.Error("the row holds a ratio or a percentage")
	}
}

func strPtr(s string) *string { return &s }

func TestRowsFromSQLVariantFollowsTheFlag(t *testing.T) {
	l := parseOut(t, runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(func(l []string) { l[0] = "ARTEX_WORKER_CONTEXT=<unset>" }))...))
	if l.Variant != "L" {
		t.Errorf("an unset flag gave variant %q, want L", l.Variant)
	}
	for _, bad := range []string{"ARTEX_WORKER_CONTEXT=2", "ARTEX_WORKER_CONTEXT=<invalid>", "ARTEX_WORKER_CONTEXT=<empty>"} {
		o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(func(l []string) { l[0] = bad }))...)
		if o.code != 2 {
			t.Errorf("%s: exit %d, want 2", bad, o.code)
		}
	}
}

func TestRowsFromSQLNoJudgeResultLeavesGatesUnknown(t *testing.T) {
	r := parseOut(t, runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil))...))
	if c, ok := r.Quality.JudgeGates["points"]; !ok || c.Source() != llmreplay.SourceUnknown {
		t.Errorf("judge points without a runner result: %v (present %v), want unknown", c, ok)
	}
}

func TestRowsFromSQLUsageThatWasNeverReportedIsUnknown(t *testing.T) {
	zero := strings.Replace(sectionLines,
		`{"lane":"planner","calls":3,"zero_usage_calls":1,"calls_with_cache_read":1,"input":420,"output":55,"cache_read":100,"cache_write":10},{"lane":"worker","calls":7,"zero_usage_calls":2,"calls_with_cache_read":2,"input":410,"output":49,"cache_read":100,"cache_write":0}`,
		`{"lane":"planner","calls":3,"zero_usage_calls":3,"calls_with_cache_read":0,"input":0,"output":0,"cache_read":0,"cache_write":0},{"lane":"worker","calls":7,"zero_usage_calls":7,"calls_with_cache_read":0,"input":0,"output":0,"cache_read":0,"cache_write":0}`, 1)
	if zero == sectionLines {
		t.Fatal("the replacement did not apply")
	}
	r := parseOut(t, runOnce(t, nil, rowsArgs(t, zero, manifestText(nil))...))
	for name, c := range map[string]llmreplay.Count{"input": r.ProviderUsage.Input, "output": r.ProviderUsage.Output,
		"cache_read": r.ProviderUsage.CacheRead, "cache_write": r.ProviderUsage.CacheWrite} {
		if c.Source() != llmreplay.SourceUnknown {
			t.Errorf("usage %s of calls that reported nothing is %v, want unknown", name, c)
		}
	}
	if r.Cache.Reporting == nil || *r.Cache.Reporting != "unknown" {
		t.Errorf("cache reporting %v, want unknown", r.Cache.Reporting)
	}
}

func TestRowsFromSQLWritesAFileOnce(t *testing.T) {
	out := filepath.Join(t.TempDir(), "row.json")
	o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--out", out)...)
	if o.code != 0 || o.stdout != "" {
		t.Fatalf("exit %d, stdout %q, stderr %s", o.code, o.stdout, o.stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := llmreplay.ParseRow(b); err != nil {
		t.Errorf("the file is not a row: %v", err)
	}
	if o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--out", out)...); o.code == 0 {
		t.Error("an existing output file was overwritten")
	}
}

// TestRowsFromSQLRowsFeedThresholds runs the whole chain: three baseline rows from sections and manifests,
// thresholds from them, a check of one K row.
func TestRowsFromSQLRowsFeedThresholds(t *testing.T) {
	bench := writeFile(t, "results.json", benchResult)
	mk := func(name string, tweak func(string) string, variantFlag string) string {
		o := runOnce(t, nil, rowsArgs(t, tweak(sectionLines), manifestText(func(l []string) { l[0] = variantFlag }), "--bench-result", bench)...)
		return writeFile(t, name, parseRowText(t, o))
	}
	same := func(s string) string { return s }
	l1 := mk("l1.json", same, "ARTEX_WORKER_CONTEXT=<unset>")
	l2 := mk("l2.json", same, "ARTEX_WORKER_CONTEXT=<unset>")
	l3 := mk("l3.json", same, "ARTEX_WORKER_CONTEXT=<unset>")
	k1 := mk("k1.json", same, "ARTEX_WORKER_CONTEXT=1")
	o := runOnce(t, nil, "compare", "thresholds", "r1="+l1, "r2="+l2, "r3="+l3)
	if o.code != 0 {
		t.Fatalf("thresholds: exit %d: %s", o.code, o.stderr)
	}
	th := writeFile(t, "th.json", o.stdout)
	o = runOnce(t, nil, "compare", "check", "--thresholds", th, "--baseline", strings.Join([]string{l1, l2, l3}, ","), "--k", k1)
	if o.code != 0 {
		t.Fatalf("check: exit %d: %s", o.code, o.stderr)
	}
	var checks []llmreplay.ThresholdCheck
	if err := json.Unmarshal([]byte(o.stdout), &checks); err != nil || len(checks) != 5 {
		t.Fatalf("checks: %v, %d\n%s", err, len(checks), o.stdout)
	}
	for _, c := range checks {
		if c.Outcome != llmreplay.OutcomeMet {
			t.Errorf("identical runs: %s is %s", c.Metric, c.Outcome)
		}
	}
}

func parseRowText(t *testing.T, o outcome) string {
	t.Helper()
	parseOut(t, o)
	return o.stdout
}

func TestRowsFromSQLRefusesMalformedInput(t *testing.T) {
	mutate := func(from, to string) string {
		if !strings.Contains(sectionLines, from) {
			t.Fatalf("the sections do not contain %q", from)
		}
		return strings.Replace(sectionLines, from, to, 1)
	}
	dropLine := func(prefix string) string {
		var keep []string
		for _, l := range strings.Split(strings.TrimSuffix(sectionLines, "\n"), "\n") {
			if !strings.Contains(l, `"section" : "`+prefix+`"`) {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n") + "\n"
	}
	cases := []struct{ name, sections, manifest string }{
		{"empty sections", "", manifestText(nil)},
		{"a line that is not JSON", sectionLines + "BEGIN\n", manifestText(nil)},
		{"an unknown section", sectionLines + `{"section" : "extra", "run_kind" : "live"}` + "\n", manifestText(nil)},
		{"a section twice", sectionLines + strings.SplitAfter(sectionLines, "\n")[2], manifestText(nil)},
		{"no task section (task not found)", dropLine("task"), manifestText(nil)},
		{"no calls section", dropLine("calls"), manifestText(nil)},
		{"no facts section", dropLine("facts"), manifestText(nil)},
		{"a replay run kind", mutate(`"run_kind" : "live", "task_id"`, `"run_kind" : "replay", "task_id"`), manifestText(nil)},
		{"an unknown field", mutate(`"intents" : 3,`, `"intents" : 3, "extra" : 1,`), manifestText(nil)},
		{"a number as text", mutate(`"p50" : 2`, `"p50" : "2"`), manifestText(nil)},
		{"a negative number", mutate(`"p90" : 3`, `"p90" : -3`), manifestText(nil)},
		{"a lane not seen in every section", mutate(`"lane":"planner","calls":3,"zero_usage_calls":1`, `"lane":"mystery","calls":3,"zero_usage_calls":1`), manifestText(nil)},
		{"more zero-usage calls than calls", mutate(`"calls":7,"zero_usage_calls":2`, `"calls":7,"zero_usage_calls":8`), manifestText(nil)},
		{"judge gates that are not unknown", mutate(`"judge_gates" : "unknown"`, `"judge_gates" : "3"`), manifestText(nil)},
		{"a manifest of another task", sectionLines, manifestText(func(l []string) { l[17] = "task_id=43" })},
		{"a manifest with another status", sectionLines, manifestText(func(l []string) { l[20] = "status=failed" })},
		{"a manifest line missing", sectionLines, strings.Join(strings.Split(manifestText(nil), "\n")[1:], "\n")},
		{"a manifest line out of order", sectionLines, manifestText(func(l []string) { l[0], l[1] = l[1], l[0] })},
		{"an extra manifest line", sectionLines, manifestText(nil) + "extra=1\n"},
		{"a manifest without a profile", sectionLines, manifestText(func(l []string) { l[11] = "context_window_k=unknown" })},
		{"a manifest without a model", sectionLines, manifestText(func(l []string) { l[10] = "model=unknown" })},
		{"an invalid image digest", sectionLines, manifestText(func(l []string) { l[7] = "image_digest=<invalid>" })},
		{"an invalid commit", sectionLines, manifestText(func(l []string) { l[8] = "source_commit=nothex" })},
		{"a manifest with no value", sectionLines, manifestText(func(l []string) { l[9] = "profile_name" })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := runOnce(t, nil, rowsArgs(t, c.sections, c.manifest)...)
			if o.code != 2 {
				t.Errorf("exit %d, want 2; stderr %s", o.code, o.stderr)
			}
			if o.stdout != "" {
				t.Errorf("output was written: %q", o.stdout)
			}
		})
	}
	// Bad arguments and bad runner results.
	if o := runOnce(t, nil, "rows-from-sql", "--manifest", writeFile(t, "m", manifestText(nil))); o.code != 2 {
		t.Errorf("no sections argument: exit %d, want 2", o.code)
	}
	if o := runOnce(t, nil, "rows-from-sql", "--sections", writeFile(t, "s", sectionLines)); o.code != 2 {
		t.Errorf("no manifest argument: exit %d, want 2", o.code)
	}
	if o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--bogus")...); o.code != 2 {
		t.Errorf("an unknown option: exit %d, want 2", o.code)
	}
	for name, body := range map[string]string{
		"a runner result that is not JSON":   "nope",
		"a runner result without gates":      `{"result":{}}`,
		"a runner result with a negative":    `{"result":{"gate_totals_over_detected":{"component":-1,"class":0,"keywords":0,"proof":0}}}`,
		"a runner result with a string":      `{"result":{"gate_totals_over_detected":{"component":"1","class":0,"keywords":0,"proof":0}}}`,
		"a runner result with a missing key": `{"result":{"gate_totals_over_detected":{"component":1}}}`,
	} {
		if o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--bench-result", writeFile(t, "r.json", body))...); o.code != 2 {
			t.Errorf("%s: exit %d, want 2", name, o.code)
		}
	}
}

// TestRowsFromSQLNeverEchoesInput plants a value in every place an error could quote and asserts that no
// error or output holds it.
func TestRowsFromSQLNeverEchoesInput(t *testing.T) {
	const secret = "planted-secret-value-xyz"
	cases := map[string][2]string{
		"a bad character in a section":   {sectionLines + "{" + secret + "\n", manifestText(nil)},
		"a secret as a section name":     {sectionLines + `{"section" : "` + secret + `", "run_kind" : "live"}` + "\n", manifestText(nil)},
		"a secret as an unknown field":   {strings.Replace(sectionLines, `"intents" : 3,`, `"`+secret+`" : 1, "intents" : 3,`, 1), manifestText(nil)},
		"a secret as a value":            {strings.Replace(sectionLines, `"p50" : 2`, `"p50" : "`+secret+`"`, 1), manifestText(nil)},
		"a secret in the run kind":       {strings.Replace(sectionLines, `"run_kind" : "live", "task_id"`, `"run_kind" : "`+secret+`", "task_id"`, 1), manifestText(nil)},
		"a secret as a manifest name":    {sectionLines, manifestText(func(l []string) { l[3] = secret + "=1" })},
		"a secret as a flag value":       {sectionLines, manifestText(func(l []string) { l[4] = "ARTEX_DATA_ENVELOPE=" + secret })},
		"a secret as a manifest commit":  {sectionLines, manifestText(func(l []string) { l[8] = "source_commit=" + secret })},
		"a secret as the model":          {sectionLines, manifestText(func(l []string) { l[10] = "model=" + secret + "://x" })},
		"a secret as the task id":        {sectionLines, manifestText(func(l []string) { l[17] = "task_id=" + secret })},
		"a secret as the worker flag":    {sectionLines, manifestText(func(l []string) { l[0] = "ARTEX_WORKER_CONTEXT=" + secret })},
		"a secret as the status":         {sectionLines, manifestText(func(l []string) { l[20] = "status=" + secret })},
		"a secret as the context window": {sectionLines, manifestText(func(l []string) { l[11] = "context_window_k=" + secret })},
		"a secret as the profile name":   {sectionLines, manifestText(func(l []string) { l[9] = "profile_name=" + secret + "://" })},
		"a secret as a price":            {sectionLines, manifestText(func(l []string) { l[12] = "price_input_per_m=" + secret })},
		"a secret in a time":             {sectionLines, manifestText(func(l []string) { l[18] = "start=" + secret })},
		"a secret as the corpus version": {sectionLines, manifestText(func(l []string) { l[16] = "corpus_version=" + secret })},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			o := runOnce(t, nil, rowsArgs(t, c[0], c[1])...)
			if strings.Contains(o.all(), secret) {
				t.Errorf("the planted value was echoed:\n%s", o.all())
			}
		})
	}
	bench := writeFile(t, "r.json", `{"result":{"gate_totals_over_detected":{"component":"`+secret+`"}}}`)
	if o := runOnce(t, nil, rowsArgs(t, sectionLines, manifestText(nil), "--bench-result", bench)...); strings.Contains(o.all(), secret) {
		t.Errorf("a planted value of the runner result was echoed:\n%s", o.all())
	}
	// A planted value in a path argument is not part of the input either.
	if o := runOnce(t, nil, "rows-from-sql", "--sections", "/nonexistent/"+secret, "--manifest", "x"); o.code == 0 || strings.Contains(o.all(), secret) {
		t.Errorf("exit %d; a path was echoed:\n%s", o.code, o.all())
	}
}

func TestRowsFromSQLReadsSectionsFromStdin(t *testing.T) {
	saved := stdin
	defer func() { stdin = saved }()
	stdin = strings.NewReader(sectionLines)
	o := runOnce(t, nil, "rows-from-sql", "--sections", "-", "--manifest", writeFile(t, "m", manifestText(nil)))
	parseOut(t, o)
	if o := runOnce(t, nil, "rows-from-sql", "--sections", filepath.Join(t.TempDir(), "absent"), "--manifest", writeFile(t, "m", manifestText(nil))); o.code != 2 {
		t.Errorf("a missing sections file: exit %d, want 2", o.code)
	}
}
