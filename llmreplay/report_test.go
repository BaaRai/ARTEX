package llmreplay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// ---- Count

func TestCountKeepsItsSourceInJSON(t *testing.T) {
	cases := []struct {
		name string
		c    Count
		want string
	}{
		{"counted", Counted(5), `{"n":5,"source":"counted"}`},
		{"measured bytes", Bytes(1024), `{"n":1024,"source":"measured_bytes"}`},
		{"provider reported", Provider(7), `{"n":7,"source":"provider_reported"}`},
		{"provider reported recorded", ProviderRecorded(8), `{"n":8,"source":"provider_reported_recorded"}`},
		{"fixture scripted", Scripted(9), `{"n":9,"source":"fixture_scripted"}`},
		{"local estimate", Estimate(10), `{"n":10,"source":"local_estimate"}`},
		{"zero is a number", Counted(0), `{"n":0,"source":"counted"}`},
		{"absent", Absent(), `{"n":null,"source":"absent"}`},
		{"reported zero", ReportedZero(), `{"n":null,"source":"reported_zero"}`},
		{"recorded not applicable", RecordedNotApplicable(), `{"n":null,"source":"recorded_not_applicable"}`},
		{"unknown", Unknown(), `{"n":null,"source":"unknown"}`},
		{"the zero value reads unknown", Count{}, `{"n":null,"source":"unknown"}`},
	}
	for _, tc := range cases {
		b, err := json.Marshal(tc.c)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if string(b) != tc.want {
			t.Errorf("%s: JSON %s, want %s", tc.name, b, tc.want)
		}
		var back Count
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("%s: round trip: %v", tc.name, err)
		}
		if back != tc.c && !(tc.c == Count{} && back == Unknown()) {
			t.Errorf("%s: round trip changed the count: %+v vs %+v", tc.name, back, tc.c)
		}
	}
}

func TestCountSourcesAndNumbers(t *testing.T) {
	if Counted(3).Source() != SourceCounted || Absent().Source() != SourceAbsent || (Count{}).Source() != SourceUnknown {
		t.Fatal("Source does not report the constructor's source")
	}
	if !Bytes(0).HasNumber() || Absent().HasNumber() || ReportedZero().HasNumber() || Unknown().HasNumber() || RecordedNotApplicable().HasNumber() {
		t.Fatal("HasNumber must be true for numbers (zero included) and false for the sources that carry none")
	}
	if got := Provider(12).String(); !strings.Contains(got, "12") || !strings.Contains(got, "provider_reported") {
		t.Errorf("String of a provider count = %q", got)
	}
	if got := ReportedZero().String(); strings.ContainsAny(got, "0123456789") || !strings.Contains(got, "reported_zero") {
		t.Errorf("String of a reported zero must not read as a number: %q", got)
	}
}

func TestCountEqualAndAtMost(t *testing.T) {
	if !Counted(5).Equal(5) || Counted(5).Equal(4) {
		t.Error("Equal")
	}
	if !Counted(5).AtMost(5) || !Counted(5).AtMost(6) || Counted(5).AtMost(4) {
		t.Error("AtMost")
	}
	for _, c := range []Count{Absent(), ReportedZero(), Unknown(), RecordedNotApplicable(), {}} {
		if c.Equal(0) || c.AtMost(0) || c.AtMost(1<<40) {
			t.Errorf("a count with no number (%s) must not satisfy Equal or AtMost", c.Source())
		}
	}
}

func TestNegativeCountIsRefused(t *testing.T) {
	for name, f := range map[string]func(int64) Count{"Counted": Counted, "Bytes": Bytes, "Provider": Provider, "ProviderRecorded": ProviderRecorded, "Scripted": Scripted, "Estimate": Estimate} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s(-1) did not panic", name)
				}
			}()
			f(-1)
		}()
	}
}

func TestEstimateFromBytes(t *testing.T) {
	for n, want := range map[int]int64{0: 0, 1: 1, 3: 1, 4: 1, 5: 2, 8: 2, 9: 3} {
		c := EstimateFromBytes(n)
		if c.Source() != SourceLocalEstimate || !c.Equal(want) {
			t.Errorf("EstimateFromBytes(%d) = %s, want %d local_estimate", n, c, want)
		}
	}
}

func TestCountUnmarshalRefusals(t *testing.T) {
	for _, doc := range []string{
		`{"n":5,"source":"absent"}`,
		`{"n":5,"source":"reported_zero"}`,
		`{"n":5,"source":"unknown"}`,
		`{"n":null,"source":"counted"}`,
		`{"n":null,"source":"provider_reported"}`,
		`{"n":-1,"source":"counted"}`,
		`{"n":1.5,"source":"counted"}`,
		`{"n":"5","source":"counted"}`,
		`{"n":1,"source":"bogus"}`,
		`{"n":1}`,
		`{"source":"counted"}`,
		`{"n":1,"source":"counted","extra":2}`,
		`5`,
		`null`,
		`"counted"`,
	} {
		var c Count
		if err := json.Unmarshal([]byte(doc), &c); err == nil {
			t.Errorf("%s was accepted as %s", doc, c)
		}
	}
}

// ---- the row schema

func sp(s string) *string { return &s }

func cp(c Count) *Count { return &c }

func fullRow() Row {
	amount := 1.5
	return Row{
		Schema: ReportSchemaV1, RunKind: "replay", Variant: "B", Commit: "c1", Flags: map[string]string{"ARTEX_WORKER_CONTEXT": ""},
		SDKVersion: "v1", GoVersion: "go1.26",
		FixtureID: sp("fx"), FixtureSHA256: sp(strings.Repeat("a", 64)), FixtureKind: sp("recorded"),
		RecordedStamp: &RecordedStamp{ModelID: "m", ModelReported: "m", ModelDigest: "d", Date: "2026-01-01"},
		Dialect:       "openai-chat", Stream: true, UsageMode: "recorded", Model: "m", ContextWindowK: 128, Lane: "worker",
		Calls:          RowCalls{WireRequests: Counted(4), UsageRows: Counted(4), Retries: Counted(0), Unmatched: Counted(0)},
		TurnsPerIntent: &RowTurns{P50: Counted(2), P90: Counted(3), Max: Counted(4)},
		Bytes: RowBytes{
			Wire:    &RowWireBytes{Total: Bytes(1000), MaxRequest: Bytes(400), System: Bytes(100), Messages: Bytes(200), ToolSchema: Bytes(300), ToolResults: Bytes(400)},
			Neutral: &RowNeutralBytes{Request: Bytes(1), System: Bytes(2), Messages: Bytes(3), ToolSchema: Bytes(4), ToolResults: Bytes(5)},
		},
		ProviderUsage: RowUsage{Input: ProviderRecorded(1), Output: ProviderRecorded(2), CacheRead: ProviderRecorded(3), CacheWrite: ProviderRecorded(4)},
		FixtureUsage:  &RowUsage{Input: Scripted(1), Output: Scripted(2), CacheRead: Scripted(3), CacheWrite: Scripted(4)},
		Estimate:      RowEstimate{TokensBytesDiv4: Estimate(250)},
		Cache:         RowCache{Markers: cp(Counted(2)), MarkedPrefixBytes: cp(Bytes(500)), SimulatedPrefixReuse: cp(Bytes(250)), Reporting: sp("unknown")},
		Cost:          RowCost{Amount: &amount, Currency: "USD", Basis: "fixture_rate_example"},
		Quality: RowQuality{GoalsProven: Counted(1), Goals: Counted(2), FindingsByStatus: map[string]Count{"open": Counted(3)}, DuplicateFindings: Counted(0),
			Facts: Counted(9), ScopeRefusals: Counted(0), OutOfScopeRequests: Counted(0), JudgeGates: map[string]Count{"points": Counted(3)}},
		Status: "done",
		Thresholds: &Thresholds{BaselineRuns: []string{"r1"}, Metrics: map[string]Threshold{
			MetricFacts: {Bound: BoundFloor, Value: Counted(10)}}},
		ThresholdChecks: []ThresholdCheck{{Metric: MetricFacts, Bound: BoundFloor, Threshold: Counted(10), Values: []Count{Counted(11)}, Outcome: OutcomeMet}},
	}
}

// leafPaths lists the dotted path of every leaf of a JSON document; a count
// cell ({"n","source"}) is one leaf.
func leafPaths(prefix string, v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		if len(t) == 2 {
			if _, ok := t["n"]; ok {
				if _, ok := t["source"]; ok {
					*out = append(*out, prefix+" [count]")
					return
				}
			}
		}
		for k, e := range t {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			leafPaths(p, e, out)
		}
	case []any:
		if len(t) == 0 {
			*out = append(*out, prefix+" []")
			return
		}
		leafPaths(prefix+"[]", t[0], out)
	default:
		*out = append(*out, prefix)
	}
}

func TestRowSchemaFieldList(t *testing.T) {
	b, err := json.Marshal(fullRow())
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var got []string
	leafPaths("", doc, &got)
	sort.Strings(got)
	want := []string{
		"bytes.neutral.messages [count]", "bytes.neutral.request [count]", "bytes.neutral.system [count]", "bytes.neutral.tool_results [count]", "bytes.neutral.tool_schema [count]",
		"bytes.wire.max_request [count]", "bytes.wire.messages [count]", "bytes.wire.system [count]", "bytes.wire.tool_results [count]", "bytes.wire.tool_schema [count]", "bytes.wire.total [count]",
		"cache.marked_prefix_bytes [count]", "cache.markers [count]", "cache.reporting", "cache.simulated_prefix_reuse [count]",
		"calls.retries [count]", "calls.unmatched [count]", "calls.usage_rows [count]", "calls.wire_requests [count]",
		"commit", "context_window_k", "cost.amount", "cost.basis", "cost.currency", "dialect",
		"estimate.tokens_bytes_div_4 [count]", "fixture_id", "fixture_kind", "fixture_sha256",
		"fixture_usage.cache_read [count]", "fixture_usage.cache_write [count]", "fixture_usage.input [count]", "fixture_usage.output [count]",
		"flags.ARTEX_WORKER_CONTEXT", "go_version", "lane", "model",
		"provider_usage.cache_read [count]", "provider_usage.cache_write [count]", "provider_usage.input [count]", "provider_usage.output [count]",
		"quality.duplicate_findings [count]", "quality.facts [count]", "quality.findings_by_status.open [count]", "quality.goals [count]", "quality.goals_proven [count]",
		"quality.judge_gates.points [count]", "quality.out_of_scope_requests [count]", "quality.scope_refusals [count]",
		"recorded_stamp.behaviour_from", "recorded_stamp.date", "recorded_stamp.dialect_transposed", "recorded_stamp.model_digest", "recorded_stamp.model_id", "recorded_stamp.model_reported", "recorded_stamp.stale",
		"run_kind", "schema", "sdk_version", "status", "stream",
		"threshold_checks[].bound", "threshold_checks[].detail", "threshold_checks[].metric", "threshold_checks[].outcome", "threshold_checks[].threshold [count]", "threshold_checks[].values[] [count]",
		"thresholds.baseline_runs[]", "thresholds.metrics.facts.bound", "thresholds.metrics.facts.value [count]",
		"turns_per_intent.max [count]", "turns_per_intent.p50 [count]", "turns_per_intent.p90 [count]",
		"usage_mode", "variant",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the row schema changed.\ngot:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestParseRowRoundTripAndStrictness(t *testing.T) {
	b, err := json.Marshal(fullRow())
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRow(b)
	if err != nil {
		t.Fatalf("ParseRow: %v", err)
	}
	b2, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(b2) {
		t.Fatal("a row does not survive a round trip")
	}
	mutate := func(f func(m map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	bad := map[string][]byte{
		"unknown field":   mutate(func(m map[string]any) { m["extra"] = 1 }),
		"wrong schema":    mutate(func(m map[string]any) { m["schema"] = "artex.replay-report/v2" }),
		"bad run kind":    mutate(func(m map[string]any) { m["run_kind"] = "dry" }),
		"trailing data":   append(append([]byte(nil), b...), []byte(` {}`)...),
		"not an object":   []byte(`[]`),
		"count with text": mutate(func(m map[string]any) { m["calls"].(map[string]any)["retries"] = "4" }),
	}
	for name, doc := range bad {
		if _, err := ParseRow(doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- Compare

func replayRow(variant string, tweak func(*Row)) Row {
	r := fullRow()
	r.Variant = variant
	r.FixtureKind = sp("synthetic")
	r.RecordedStamp = nil
	r.UsageMode = "scripted"
	r.ProviderUsage = RowUsage{Input: Absent(), Output: Absent(), CacheRead: Absent(), CacheWrite: Absent()}
	if tweak != nil {
		tweak(&r)
	}
	return r
}

func cellOf(t *testing.T, res Result, field string) Cell {
	t.Helper()
	for _, c := range res.Cells {
		if c.Field == field {
			return c
		}
	}
	t.Fatalf("no cell %s in the result", field)
	return Cell{}
}

func TestCompareReplayRowsGiveAbsoluteDifferencesOnly(t *testing.T) {
	a := replayRow("B", nil)
	b := replayRow("C1", func(r *Row) {
		r.Commit = "c2"
		r.Flags = map[string]string{"ARTEX_WORKER_CONTEXT": "1"}
		r.Bytes.Wire.Total = Bytes(1300)
		r.Bytes.Wire.System = Bytes(40)
		r.Calls.WireRequests = Counted(4)
		r.FixtureUsage.Input = Scripted(25)
	})
	res := Compare(a, b)
	if !res.Comparable {
		t.Fatalf("rows that differ in commit, variant and flags only must compare: %s", res.Reason)
	}
	c := cellOf(t, res, "bytes.wire.total")
	if c.Kind != KindAbsoluteDifference || c.AbsDiff == nil || !c.AbsDiff.Equal(300) || c.AbsDiff.Source() != SourceMeasuredBytes {
		t.Errorf("bytes.wire.total: %+v", c)
	}
	c = cellOf(t, res, "bytes.wire.system")
	if c.Kind != KindAbsoluteDifference || c.AbsDiff == nil || !c.AbsDiff.Equal(60) {
		t.Errorf("a decrease is an absolute difference too: %+v", c)
	}
	c = cellOf(t, res, "fixture_usage.input")
	if c.Kind != KindAbsoluteDifference || c.AbsDiff == nil || !c.AbsDiff.Equal(24) || c.AbsDiff.Source() != SourceFixtureScripted {
		t.Errorf("fixture_usage.input: %+v", c)
	}
	c = cellOf(t, res, "calls.wire_requests")
	if c.Kind != KindAbsoluteDifference || c.AbsDiff == nil || !c.AbsDiff.Equal(0) {
		t.Errorf("calls.wire_requests: %+v", c)
	}
	for _, c := range res.Cells {
		if c.Kind == KindRelativeChange || c.Percent != "" {
			t.Errorf("replay rows must not produce a relative change: %+v", c)
		}
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"percent", "ratio", "relative", "%"} {
		if strings.Contains(string(out), word) {
			t.Errorf("the comparison of replay rows mentions %q: %s", word, out)
		}
	}
}

func TestCompareReplayDoesNotMakePercentagesFromRecordedProviderNumbers(t *testing.T) {
	a := replayRow("B", func(r *Row) { r.ProviderUsage.Input = ProviderRecorded(1000) })
	b := replayRow("C1", func(r *Row) { r.ProviderUsage.Input = ProviderRecorded(500) })
	c := cellOf(t, Compare(a, b), "provider_usage.input")
	if c.Kind != KindAbsoluteDifference || c.Percent != "" || c.AbsDiff == nil || !c.AbsDiff.Equal(500) {
		t.Errorf("recorded provider numbers in replay rows give an absolute difference: %+v", c)
	}
}

func TestCompareNotComparableNamesTheReason(t *testing.T) {
	base := replayRow("B", nil)
	cases := map[string]func(*Row){
		"fixture_sha256":   func(r *Row) { r.FixtureSHA256 = sp(strings.Repeat("b", 64)) },
		"fixture_id":       func(r *Row) { r.FixtureID = sp("other") },
		"fixture_kind":     func(r *Row) { r.FixtureKind = sp("recorded") },
		"model":            func(r *Row) { r.Model = "other-model" },
		"dialect":          func(r *Row) { r.Dialect = "anthropic-messages" },
		"stream":           func(r *Row) { r.Stream = false },
		"sdk_version":      func(r *Row) { r.SDKVersion = "v2" },
		"go_version":       func(r *Row) { r.GoVersion = "go1.27" },
		"usage_mode":       func(r *Row) { r.UsageMode = "absent" },
		"context_window_k": func(r *Row) { r.ContextWindowK = 64 },
		"run_kind":         func(r *Row) { r.RunKind = "live" },
		"lane":             func(r *Row) { r.Lane = "planner" },
		"recorded_stamp":   func(r *Row) { r.RecordedStamp = &RecordedStamp{ModelID: "m"} },
	}
	for field, mod := range cases {
		other := replayRow("C1", mod)
		res := Compare(base, other)
		if res.Comparable || len(res.Cells) != 0 {
			t.Errorf("%s: rows were compared", field)
			continue
		}
		if !strings.HasPrefix(res.Reason, "not comparable: ") || !strings.Contains(res.Reason, field) {
			t.Errorf("%s: reason %q does not name the field", field, res.Reason)
		}
		if strings.Contains(res.Reason, "other-model") || strings.Contains(res.Reason, strings.Repeat("b", 64)) {
			t.Errorf("%s: reason prints a value: %q", field, res.Reason)
		}
	}
	// Commit, variant and flags are not stamps of comparability.
	other := replayRow("C-all", func(r *Row) { r.Commit = "zzz"; r.Flags = map[string]string{"ARTEX_CACHE_PREFIX": "1"} })
	if res := Compare(base, other); !res.Comparable {
		t.Errorf("commit, variant and flags must not block a comparison: %s", res.Reason)
	}
}

func TestCompareCellsOfDifferentSourcesAreNotCompared(t *testing.T) {
	a := replayRow("B", func(r *Row) { r.Calls.Retries = Counted(2) })
	b := replayRow("C1", func(r *Row) { r.Calls.Retries = Bytes(5) })
	c := cellOf(t, Compare(a, b), "calls.retries")
	if c.Kind != KindNotComparable || c.AbsDiff != nil || !strings.HasPrefix(c.Reason, "not comparable: ") {
		t.Errorf("sources counted and measured_bytes: %+v", c)
	}
}

func TestCompareCellsWithoutNumbersAreNotSubtracted(t *testing.T) {
	a := replayRow("B", nil)
	b := replayRow("C1", nil)
	c := cellOf(t, Compare(a, b), "provider_usage.input")
	if c.Kind != KindNoNumber || c.AbsDiff != nil {
		t.Errorf("absent against absent: %+v", c)
	}
	a2 := replayRow("B", func(r *Row) { r.ProviderUsage.Input = ReportedZero() })
	c = cellOf(t, Compare(a2, b), "provider_usage.input")
	if c.Kind != KindNotComparable {
		t.Errorf("reported_zero against absent must not compare: %+v", c)
	}
}

func liveRow(variant string, tweak func(*Row)) Row {
	r := Row{
		Schema: ReportSchemaV1, RunKind: "live", Variant: variant, Commit: "c1", Flags: map[string]string{},
		SDKVersion: "v1", GoVersion: "go1.26", Dialect: "openai-chat", Stream: true, UsageMode: "live", Model: "m", ContextWindowK: 128,
		Lane:          "worker",
		ProviderUsage: RowUsage{Input: Provider(1000), Output: Provider(100), CacheRead: Provider(0), CacheWrite: Provider(0)},
		Bytes:         RowBytes{Neutral: &RowNeutralBytes{Request: Bytes(5000)}},
		Calls:         RowCalls{UsageRows: Counted(10)},
		Status:        "done",
	}
	if tweak != nil {
		tweak(&r)
	}
	return r
}

func TestCompareLiveProviderReportedGivesARelativeChange(t *testing.T) {
	a := liveRow("L", nil)
	b := liveRow("K", func(r *Row) {
		r.ProviderUsage.Input = Provider(800)
		r.ProviderUsage.Output = Provider(133)
		r.Bytes.Neutral.Request = Bytes(2500)
		r.Calls.UsageRows = Counted(5)
	})
	res := Compare(a, b)
	if !res.Comparable {
		t.Fatalf("live rows: %s", res.Reason)
	}
	c := cellOf(t, res, "provider_usage.input")
	if c.Kind != KindRelativeChange || c.Percent != "-20.0%" || !c.A.Equal(1000) || !c.B.Equal(800) || c.RunsA != 1 || c.RunsB != 1 {
		t.Errorf("provider_usage.input: %+v", c)
	}
	c = cellOf(t, res, "provider_usage.output")
	if c.Kind != KindRelativeChange || c.Percent != "+33.0%" {
		t.Errorf("provider_usage.output: %+v", c)
	}
	// No other source gets a percentage, live or not.
	for _, f := range []string{"bytes.neutral.request", "calls.usage_rows"} {
		c = cellOf(t, res, f)
		if c.Kind != KindAbsoluteDifference || c.Percent != "" {
			t.Errorf("%s: %+v", f, c)
		}
	}
	// A zero baseline has no relative change.
	c = cellOf(t, res, "provider_usage.cache_read")
	if c.Kind != KindNotComparable || c.Percent != "" {
		t.Errorf("a zero baseline must not give a relative change: %+v", c)
	}
}

func TestCompareRelativeChangeRounding(t *testing.T) {
	for _, tc := range []struct {
		a, b int64
		want string
	}{
		{1000, 1234, "+23.4%"}, {3, 4, "+33.3%"}, {3, 2, "-33.3%"}, {7, 7, "+0.0%"}, {10, 0, "-100.0%"}, {1, 1000, "+99900.0%"},
	} {
		c := cellOf(t, Compare(liveRow("L", func(r *Row) { r.ProviderUsage.Input = Provider(tc.a) }),
			liveRow("K", func(r *Row) { r.ProviderUsage.Input = Provider(tc.b) })), "provider_usage.input")
		if c.Percent != tc.want {
			t.Errorf("%d to %d: %q, want %q", tc.a, tc.b, c.Percent, tc.want)
		}
	}
}

func TestCompareLiveWithReplayIsNotComparable(t *testing.T) {
	res := Compare(replayRow("B", nil), liveRow("K", nil))
	if res.Comparable || !strings.Contains(res.Reason, "run_kind") {
		t.Errorf("replay against live: %+v", res)
	}
}

// ---- thresholds

func thresholdRow(variant string, goals, gates, dup, facts, turns int64) Row {
	return liveRow(variant, func(r *Row) {
		r.Lane = "*"
		r.TurnsPerIntent = &RowTurns{P50: Counted(turns), P90: Counted(turns + 2), Max: Counted(turns + 4)}
		r.Quality = RowQuality{GoalsProven: Counted(goals), Goals: Counted(6), DuplicateFindings: Counted(dup), Facts: Counted(facts),
			JudgeGates: map[string]Count{"points": Counted(gates)}}
	})
}

func baselineOf(rows ...Row) []BaselineRun {
	var out []BaselineRun
	for i, r := range rows {
		out = append(out, BaselineRun{ID: "run-" + string(rune('a'+i)), Row: r})
	}
	return out
}

func wantThreshold(t *testing.T, th Thresholds, metric string, bound Bound, n int64) {
	t.Helper()
	got, ok := th.Metrics[metric]
	if !ok {
		t.Errorf("no threshold for %s", metric)
		return
	}
	if got.Bound != bound || !got.Value.Equal(n) || got.Value.Source() != SourceCounted {
		t.Errorf("%s: %s %s, want %s %d counted", metric, got.Bound, got.Value, bound, n)
	}
}

func TestDeriveThresholdsFromThreeBaselineRuns(t *testing.T) {
	th, err := DeriveThresholds(baselineOf(
		thresholdRow("L", 3, 2, 2, 100, 10),
		thresholdRow("L", 5, 3, 1, 110, 12),
		thresholdRow("L", 4, 3, 3, 120, 11)), DefaultThresholdFactors)
	if err != nil {
		t.Fatal(err)
	}
	wantThreshold(t, th, MetricGoalsProven, BoundFloor, 4)         // median 4
	wantThreshold(t, th, MetricJudgeGatePoints, BoundFloor, 3)     // median 3
	wantThreshold(t, th, MetricDuplicateFindings, BoundCeiling, 2) // median 2
	wantThreshold(t, th, MetricFacts, BoundFloor, 99)              // 0.9 * 110
	wantThreshold(t, th, MetricTurnsPerIntent, BoundCeiling, 13)   // ceil(1.1 * 11) = 13
	if len(th.BaselineRuns) != 3 || th.BaselineRuns[0] != "run-a" {
		t.Errorf("baseline run ids: %v", th.BaselineRuns)
	}
}

func TestDeriveThresholdsRoundsInTheSafeDirection(t *testing.T) {
	th, err := DeriveThresholds(baselineOf(
		thresholdRow("L", 1, 1, 1, 10, 10),
		thresholdRow("L", 2, 2, 2, 20, 10),
		thresholdRow("L", 3, 3, 3, 30, 11),
		thresholdRow("L", 4, 4, 4, 40, 12)), DefaultThresholdFactors)
	if err != nil {
		t.Fatal(err)
	}
	wantThreshold(t, th, MetricGoalsProven, BoundFloor, 2)         // median 2.5, floor
	wantThreshold(t, th, MetricDuplicateFindings, BoundCeiling, 3) // median 2.5, ceiling
	wantThreshold(t, th, MetricFacts, BoundFloor, 22)              // 0.9 * 25 = 22.5, rounded down
	wantThreshold(t, th, MetricTurnsPerIntent, BoundCeiling, 12)   // 1.1 * 10.5 = 11.55, rounded up
}

func TestDeriveThresholdsRefusals(t *testing.T) {
	three := func(mod func(rows []Row)) []BaselineRun {
		rows := []Row{thresholdRow("L", 3, 2, 2, 100, 10), thresholdRow("L", 4, 2, 2, 100, 10), thresholdRow("L", 5, 2, 2, 100, 10)}
		if mod != nil {
			mod(rows)
		}
		return baselineOf(rows...)
	}
	cases := map[string][]BaselineRun{
		"two runs only":            three(nil)[:2],
		"a K row in the baseline":  three(func(r []Row) { r[1].Variant = "K" }),
		"a replay row":             three(func(r []Row) { r[0] = replayRow("L", nil) }),
		"not the run total":        three(func(r []Row) { r[2].Lane = "worker" }),
		"an unknown cell":          three(func(r []Row) { r[0].Quality.Facts = Unknown() }),
		"a provider cell as goals": three(func(r []Row) { r[0].Quality.GoalsProven = Provider(3) }),
		"missing turns":            three(func(r []Row) { r[1].TurnsPerIntent = nil }),
		"missing judge points":     three(func(r []Row) { r[1].Quality.JudgeGates = nil }),
		"rows of different models": three(func(r []Row) { r[1].Model = "other" }),
	}
	for name, base := range cases {
		if _, err := DeriveThresholds(base, DefaultThresholdFactors); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dup := three(nil)
	dup[1].ID = dup[0].ID
	if _, err := DeriveThresholds(dup, DefaultThresholdFactors); err == nil {
		t.Error("duplicate baseline ids accepted")
	}
	empty := three(nil)
	empty[0].ID = ""
	if _, err := DeriveThresholds(empty, DefaultThresholdFactors); err == nil {
		t.Error("empty baseline id accepted")
	}
	for _, f := range []ThresholdFactors{{0, 11}, {9, 0}, {11, 11}, {9, 9}, {-1, 11}} {
		if _, err := DeriveThresholds(three(nil), f); err == nil {
			t.Errorf("factors %+v accepted", f)
		}
	}
}

func checkOf(t *testing.T, checks []ThresholdCheck, metric string) ThresholdCheck {
	t.Helper()
	for _, c := range checks {
		if c.Metric == metric {
			return c
		}
	}
	t.Fatalf("no threshold check for %s", metric)
	return ThresholdCheck{}
}

func TestThresholdChecksAreAKindOfTheirOwnWithoutARatio(t *testing.T) {
	baseline := []Row{thresholdRow("L", 3, 3, 1, 100, 10), thresholdRow("L", 4, 3, 2, 100, 10), thresholdRow("L", 5, 3, 3, 100, 10)}
	th, err := DeriveThresholds(baselineOf(baseline...), DefaultThresholdFactors)
	if err != nil {
		t.Fatal(err)
	}
	// goals floor 4 (L spread 2); duplicate ceiling 2 (L spread 2).
	k := func(goals, dup int64) []Row {
		return []Row{thresholdRow("K", goals, 3, dup, 100, 10), thresholdRow("K", goals, 3, dup, 100, 10), thresholdRow("K", goals, 3, dup, 100, 10)}
	}
	cases := []struct {
		name         string
		goals, dup   int64
		goalsOutcome string
		goalsDetail  string
		dupOutcome   string
		dupDetail    string
	}{
		{"both met", 5, 1, OutcomeMet, "", OutcomeMet, ""},
		{"inside the L spread", 3, 3, OutcomeWithinVariation, "below L", OutcomeWithinVariation, "above L"},
		{"regression", 0, 6, OutcomeNotMet, "regression in goals_proven", OutcomeNotMet, "regression in duplicate_findings"},
	}
	for _, tc := range cases {
		checks, err := CheckThresholds(th, baseline, k(tc.goals, tc.dup))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		g := checkOf(t, checks, MetricGoalsProven)
		if g.Outcome != tc.goalsOutcome || g.Detail != tc.goalsDetail || !g.Threshold.Equal(4) || g.Bound != BoundFloor || len(g.Values) != 3 || !g.Values[0].Equal(tc.goals) {
			t.Errorf("%s: goals check %+v", tc.name, g)
		}
		d := checkOf(t, checks, MetricDuplicateFindings)
		if d.Outcome != tc.dupOutcome || d.Detail != tc.dupDetail || !d.Threshold.Equal(2) {
			t.Errorf("%s: duplicate check %+v", tc.name, d)
		}
		out, err := json.Marshal(checks)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"percent", "ratio", "relative", "%"} {
			if strings.Contains(string(out), word) {
				t.Errorf("%s: a threshold check mentions %q: %s", tc.name, word, out)
			}
		}
	}
}

func TestCheckThresholdsRefusals(t *testing.T) {
	baseline := []Row{thresholdRow("L", 3, 3, 1, 100, 10), thresholdRow("L", 4, 3, 2, 100, 10), thresholdRow("L", 5, 3, 3, 100, 10)}
	th, err := DeriveThresholds(baselineOf(baseline...), DefaultThresholdFactors)
	if err != nil {
		t.Fatal(err)
	}
	k := thresholdRow("K", 5, 3, 1, 100, 10)
	if _, err := CheckThresholds(th, baseline, nil); err == nil {
		t.Error("no K rows accepted")
	}
	replay := replayRow("K", nil)
	if _, err := CheckThresholds(th, baseline, []Row{replay}); err == nil {
		t.Error("a replay row accepted as K")
	}
	wrongModel := k
	wrongModel.Model = "other"
	if _, err := CheckThresholds(th, baseline, []Row{wrongModel}); err == nil {
		t.Error("a K row of another model accepted")
	}
	notK := thresholdRow("L", 5, 3, 1, 100, 10)
	if _, err := CheckThresholds(th, baseline, []Row{notK}); err == nil {
		t.Error("an L row accepted as K")
	}
	missing := th
	missing.Metrics = map[string]Threshold{MetricFacts: th.Metrics[MetricFacts]}
	if _, err := CheckThresholds(missing, baseline, []Row{k}); err == nil {
		t.Error("thresholds missing a metric accepted")
	}
	unknownCell := thresholdRow("K", 5, 3, 1, 100, 10)
	unknownCell.Quality.Facts = Unknown()
	if _, err := CheckThresholds(th, baseline, []Row{unknownCell}); err == nil {
		t.Error("a K row with an unknown cell accepted")
	}
}

// ---- guard tests

func isNumericName(name string, local map[string]bool) bool {
	switch name {
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "float32", "float64", "byte", "rune", "complex64", "complex128":
		return true
	}
	return local[name]
}

// TestCountHasNoNumericAccessor: the exported API of report.go returns no
// number. A method that gave the value of a Count back would let any package
// add, subtract or divide counts of different sources.
func TestCountHasNoNumericAccessor(t *testing.T) {
	typ := reflect.TypeOf(Count{})
	for i := 0; i < typ.NumField(); i++ {
		if f := typ.Field(i); f.IsExported() {
			t.Errorf("Count has the exported field %s", f.Name)
		}
	}
	for _, rt := range []reflect.Type{typ, reflect.PointerTo(typ)} {
		for i := 0; i < rt.NumMethod(); i++ {
			m := rt.Method(i)
			for o := 0; o < m.Type.NumOut(); o++ {
				switch m.Type.Out(o).Kind() {
				case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
					reflect.Uintptr, reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
					t.Errorf("Count.%s returns a number (%s)", m.Name, m.Type.Out(o))
				}
			}
		}
	}
	src, err := os.ReadFile("report.go")
	if err != nil {
		t.Fatal(err)
	}
	if bad := numericExports("report.go", src); len(bad) > 0 {
		t.Fatalf("report.go exports a function or method that returns a number: %s", strings.Join(bad, ", "))
	}
}

func TestNumericExportsCheckerSeesAnAccessor(t *testing.T) {
	bad := `package p
type Count struct{ n int64 }
type Num int64
func (c Count) Int() int64 { return c.n }
func (c Count) Pair() (string, uint8) { return "", 0 }
func (c *Count) Value() (Num, error) { return 0, nil }
func Total(a, b Count) float64 { return 0 }
func (c Count) hidden() int { return 1 }
func (c Count) Equal(n int64) bool { return false }
func (c Count) String() string { return "" }
func (c Count) MarshalJSON() ([]byte, error) { return nil, nil }
type unexp struct{}
func (unexp) Len() int { return 0 }
`
	got := numericExports("p.go", []byte(bad))
	sort.Strings(got)
	want := []string{"Count.Int", "Count.Pair", "Count.Value", "Total"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("numericExports = %v, want %v", got, want)
	}
}

func TestNoPackageOutsideLlmreplayDividesCounts(t *testing.T) {
	root, module := moduleRoot(t)
	found, scanned := divisionsOutside(t, root, module)
	if scanned == 0 {
		t.Fatal("the walk found no Go file outside llmreplay")
	}
	if len(found) > 0 {
		t.Fatalf("a package outside llmreplay reads a count as a number and divides:\n%s", strings.Join(found, "\n"))
	}
}

func TestDivisionCheckerSeesDivisionOfCounts(t *testing.T) {
	const module = "example.test/mod"
	cases := []struct {
		name, src string
		want      int
	}{
		{"imports the package and divides", `package p
import "example.test/mod/llmreplay"
var _ llmreplay.Count
func f(a, b int64) int64 { return a / b }`, 1},
		{"divide-assign", `package p
import "example.test/mod/llmreplay"
var _ llmreplay.Count
func f(a, b int64) int64 { a /= b; return a }`, 1},
		{"decodes a count cell into a number and divides", `package p
type cell struct {
	N      int64  ` + "`json:\"n\"`" + `
	Source string ` + "`json:\"source\"`" + `
}
func f(a, b cell) int64 { return a.N / b.N }`, 1},
		{"walks a count by reflection", `package p
import ("reflect"; "example.test/mod/llmreplay")
var _ llmreplay.Count
var _ = reflect.ValueOf`, 1},
		{"division of constants is not a count", `package p
import "example.test/mod/llmreplay"
var _ llmreplay.Count
const half = 10 / 2`, 0},
		{"no link to a count", `package p
func f(a, b int64) int64 { return a / b }`, 0},
		{"imports another package of the module", `package p
import "example.test/mod/llmrec"
func f(a, b int64) int64 { return a / b }`, 0},
	}
	for _, tc := range cases {
		got := divisionFindings("x.go", []byte(tc.src), module)
		if len(got) != tc.want {
			t.Errorf("%s: %d findings (%v), want %d", tc.name, len(got), got, tc.want)
		}
	}
}

// ---- report path and file

func TestReportPathFromEnv(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k != "ARTEX_REPLAY_REPORT" {
				t.Errorf("read %s", k)
			}
			return v
		}
	}
	if p, err := ReportPathFromEnv(env("")); p != "" || err != nil {
		t.Errorf("unset: %q %v", p, err)
	}
	if p, err := ReportPathFromEnv(env("/var/tmp/out/report.jsonl")); p != "/var/tmp/out/report.jsonl" || err != nil {
		t.Errorf("absolute: %q %v", p, err)
	}
	for _, bad := range []string{"report.jsonl", "./report.jsonl", "~/report.jsonl", "/repo/benchmark-results/r.jsonl", "/a/../b.jsonl", "/a/benchmark-results"} {
		if p, err := ReportPathFromEnv(env(bad)); err == nil {
			t.Errorf("%q accepted as %q", bad, p)
		}
	}
}

func TestWriteReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out", "report.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReport(path, fullRow(), map[string]int{"x": 1}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want 2", len(lines))
	}
	if _, err := ParseRow([]byte(lines[0])); err != nil {
		t.Errorf("first line is not a row: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v, want 0600", fi.Mode(), err)
	}
	if err := WriteReport("relative.jsonl", fullRow()); err == nil {
		t.Error("a relative path was accepted")
		os.Remove("relative.jsonl")
	}
	if err := WriteReport(filepath.Join(dir, "benchmark-results", "r.jsonl"), fullRow()); err == nil {
		t.Error("a benchmark-results path was accepted")
	}
	root, _ := moduleRoot(t)
	inside := filepath.Join(root, "llmreplay", "must-not-exist.jsonl")
	if err := WriteReport(inside, fullRow()); err == nil {
		t.Error("a path inside the repository was accepted")
	}
	if _, err := os.Stat(inside); err == nil {
		os.Remove(inside)
		t.Error("the file inside the repository was created")
	}
	if err := WriteReport(filepath.Join(dir, "no-such-dir", "r.jsonl"), fullRow()); err == nil {
		t.Error("a missing directory was not reported")
	}
}

// The checks look at where the file would really land: a symlinked directory leads into the
// repository or into a benchmark-results directory just as a plain path does.
func TestWriteReportFollowsSymlinkedDirectoriesBeforeItChecksThePath(t *testing.T) {
	dir := t.TempDir()
	root, _ := moduleRoot(t)
	inRepo := filepath.Join(root, "llmreplay")
	link := filepath.Join(dir, "to-repo")
	if err := os.Symlink(inRepo, link); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(inRepo, "must-not-exist-via-link.jsonl")
	if err := WriteReport(filepath.Join(link, "must-not-exist-via-link.jsonl"), fullRow()); err == nil {
		t.Error("a path inside the repository, reached through a symlink, was accepted")
	}
	if _, err := os.Lstat(target); err == nil {
		os.Remove(target)
		t.Error("the file was created inside the repository")
	}

	results := filepath.Join(dir, "benchmark-results")
	if err := os.Mkdir(results, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(results, alias); err != nil {
		t.Fatal(err)
	}
	if err := WriteReport(filepath.Join(alias, "r.jsonl"), fullRow()); err == nil {
		t.Error("a benchmark-results directory, reached through a symlink, was accepted")
	}
	if _, err := os.Lstat(filepath.Join(results, "r.jsonl")); err == nil {
		t.Error("the file was created in benchmark-results")
	}
}

// The file is written to a temporary name and renamed over the target, so a symlink at the
// target is replaced and what it pointed at is not written through.
func TestWriteReportDoesNotWriteThroughASymlinkAtTheTarget(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "report.jsonl")
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	if err := WriteReport(path, fullRow()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "keep me\n" {
		t.Fatalf("the file behind the symlink changed: %q, %v", got, err)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the report is %v, %v; want a regular file of mode 0600", fi, err)
	}
	// A second write replaces the first.
	if err := WriteReport(path, map[string]int{"x": 2}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(got)) != `{"x":2}` {
		t.Fatalf("the report after a second write: %q, %v", got, err)
	}
}

// A write that fails leaves no temporary file behind.
func TestWriteReportLeavesNoTemporaryFileWhenItFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "taken")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReport(path, fullRow()); err == nil {
		t.Fatal("a directory at the target was overwritten")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "taken" {
		t.Errorf("the directory holds %d entries after a failed write, want only the target", len(entries))
	}
}
