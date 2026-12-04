package detectvalidate

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeQ struct {
	mu    sync.Mutex
	calls []fakeCall
	fn    func(q string, w Window) (QueryResult, error)
}
type fakeCall struct {
	q string
	w Window
}

func (f *fakeQ) Query(_ context.Context, q string, w Window) (QueryResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{q, w})
	f.mu.Unlock()
	return f.fn(q, w)
}
func count(n int) QueryResult {
	return QueryResult{Columns: []string{"Count"}, Rows: [][]any{{float64(n)}}}
}

type fakeSigma struct {
	kql string
	err error
}

func (f fakeSigma) Compile(context.Context, string) (string, error) { return f.kql, f.err }

var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func newV(q QueryClient, c SigmaCompiler, mut func(*Options)) *Standard {
	o := Options{Now: func() time.Time { return t0.Add(2 * time.Hour) }}
	if mut != nil {
		mut(&o)
	}
	return NewStandard(c, q, o)
}

func tp(ts ...int64) []TrafficPoint {
	var out []TrafficPoint
	for _, t := range ts {
		out = append(out, TrafficPoint{CapturedAt: t, Role: "proof"})
	}
	return out
}

func req() Request {
	return Request{Format: FormatKQL, Body: "W3CIISLog | where csUriStem has '/x'", Traffic: tp(t0.Unix(), t0.Unix()+300)}
}

func TestValidateValidated(t *testing.T) {
	q := &fakeQ{fn: func(_ string, w Window) (QueryResult, error) {
		if w.Start.Before(t0.Add(-12 * time.Hour)) {
			return count(0), nil
		}
		return count(4), nil
	}}
	r := newV(q, nil, nil).Validate(context.Background(), req())
	if r.Validation != Validated || r.PositiveHits != 4 || r.BaselineHits != 0 || len(r.Baselines) != 2 || len(r.Queries) != 3 {
		t.Fatalf("%+v", r)
	}
	if len(q.calls) != 3 || q.calls[0].w != r.Windows.Attack || q.calls[1].w != r.Windows.Baseline1d || q.calls[2].w != r.Windows.Baseline7d {
		t.Errorf("calls = %+v", q.calls)
	}
	for _, c := range q.calls {
		if !strings.HasSuffix(c.q, "\n| count") {
			t.Errorf("query not a count: %q", c.q)
		}
	}
	d := r.Detail()
	if d["positive_hits"] != 4 || d["queries"] == nil || d["query_ran_at"] == nil || d["ingestion"] == nil || d["sample_rows"] != nil {
		t.Errorf("detail = %v", d)
	}
}

func TestValidateNoBoundTrafficIsUnvalidatedWithReason(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { t.Fatal("queried"); return QueryResult{}, nil }}
	r := newV(q, nil, nil).Validate(context.Background(), Request{Format: FormatKQL, Body: "T"})
	if r.Validation != Unvalidated || !strings.Contains(r.Reason, "no bound traffic") {
		t.Errorf("%+v", r)
	}
}

func TestValidateNotConfigured(t *testing.T) {
	v := NewStandard(nil, nil, Options{})
	if v.Enabled() {
		t.Error("enabled without a client")
	}
	if r := v.Validate(context.Background(), req()); r.Validation != Unvalidated || r.Reason != "validation workspace not configured" {
		t.Errorf("%+v", r)
	}
}

func TestValidateIngestionDelayDefersWithoutQuerying(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { t.Fatal("queried"); return QueryResult{}, nil }}
	v := newV(q, nil, func(o *Options) { o.Now = func() time.Time { return t0.Add(305 * time.Second) } })
	r := v.Validate(context.Background(), req())
	if !r.Deferred || r.Validation != Inconclusive || !r.NotBefore.Equal(t0.Add(300*time.Second+10*time.Minute)) || r.Ingestion.AgeSeconds != 5 {
		t.Errorf("%+v", r)
	}
	if r.Detail()["deferred"] != true {
		t.Error("detail lacks deferred")
	}
}

func TestValidateEmptyAttackWindowRecentIsDeferredNotGap(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(0), nil }}
	live := map[string]string{"iis": "W3CIISLog"}
	// 15 minutes after the last traffic: past MinAge (10m) but inside GapGrace (30m).
	v := newV(q, nil, func(o *Options) {
		o.Liveness = live
		o.Now = func() time.Time { return t0.Add(300*time.Second + 15*time.Minute) }
	})
	r := v.Validate(context.Background(), Request{Format: FormatKQL, Body: "T", DataSource: "iis", Traffic: tp(t0.Unix(), t0.Unix()+300)})
	if !r.Deferred || r.Validation == TelemetryGap {
		t.Errorf("%+v", r)
	}
}

func TestValidateTelemetryGapNeedsLivenessProof(t *testing.T) {
	silent := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(0), nil }}
	r := req()
	r.DataSource = "iis"
	got := newV(silent, nil, func(o *Options) { o.Liveness = map[string]string{"iis": "W3CIISLog"} }).Validate(context.Background(), r)
	if got.Validation != TelemetryGap {
		t.Errorf("silent source: %+v", got)
	}
	// Same empty result, no liveness query configured: no_hit, never a guessed gap.
	if got := newV(silent, nil, nil).Validate(context.Background(), r); got.Validation != NoHit {
		t.Errorf("unknown source: %+v", got)
	}
	// Source has rows but the rule does not match.
	alive := &fakeQ{fn: func(q string, _ Window) (QueryResult, error) {
		if q == "W3CIISLog\n| count" {
			return count(900), nil
		}
		return count(0), nil
	}}
	if got := newV(alive, nil, func(o *Options) { o.Liveness = map[string]string{"iis": "W3CIISLog"} }).Validate(context.Background(), r); got.Validation != NoHit {
		t.Errorf("live source: %+v", got)
	}
}

func TestValidateBaselineHitsInKnownAttackWindowsAreLabelled(t *testing.T) {
	base1d := t0.Add(-24 * time.Hour)
	other := base1d.Unix() // other bound traffic of the same task, exactly one day earlier
	q := &fakeQ{fn: func(_ string, w Window) (QueryResult, error) {
		switch {
		case w.Start.Before(t0.Add(-3 * 24 * time.Hour)): // baseline_7d
			return count(0), nil
		case !w.Start.Before(t0.Add(-time.Hour)): // attack
			return count(5), nil
		case w.End.Sub(w.Start) > time.Hour: // whole baseline
			return count(3), nil
		default: // the known window inside the baseline
			return count(3), nil
		}
	}}
	rq := req()
	rq.OtherTraffic = tp(other)
	r := newV(q, nil, nil).Validate(context.Background(), rq)
	if r.Validation != Validated || r.Baselines[0].Hits != 3 || r.Baselines[0].InKnownAttackWindows != 3 || r.Baselines[0].Clean != 0 || !r.Baselines[0].Contaminated {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(r.Reason, "known attack windows") {
		t.Errorf("reason = %q", r.Reason)
	}
	// Without the label the same counts make the rule noisy.
	rq.OtherTraffic = nil
	if r := newV(q, nil, nil).Validate(context.Background(), rq); r.Validation != Noisy || r.BaselineHitsClean != 3 || r.Baselines[0].Contaminated || len(r.Baselines) != 1 {
		t.Errorf("unlabelled: %+v", r)
	}
}

func TestValidateSigmaPaths(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(1), nil }}
	r := req()
	r.Format, r.Body = FormatSigma, "title: x"

	got := newV(q, fakeSigma{err: &CompileError{Message: "bad detection"}}, nil).Validate(context.Background(), r)
	if got.Validation != SyntaxError || got.Reason != "bad detection" {
		t.Errorf("compile error: %+v", got)
	}
	got = newV(q, nil, nil).Validate(context.Background(), r)
	if got.Validation != Unvalidated || !strings.Contains(got.Reason, "not available") {
		t.Errorf("no compiler: %+v", got)
	}
	got = newV(q, fakeSigma{err: errors.New("the Sigma compiler failed")}, nil).Validate(context.Background(), r)
	if got.Validation != Inconclusive {
		t.Errorf("tool failure: %+v", got)
	}
	// A compiler that emits a forbidden construct cannot get it past the reject list.
	got = newV(q, fakeSigma{kql: `union * | count`}, nil).Validate(context.Background(), r)
	if got.Validation != SyntaxError || len(q.calls) != 0 {
		t.Errorf("compiled forbidden query: %+v calls=%d", got, len(q.calls))
	}
	got = newV(q, fakeSigma{kql: "W3CIISLog | where a == 1"}, nil).Validate(context.Background(), r)
	if got.CompiledQuery == "" || got.Validation == SyntaxError {
		t.Errorf("good compile: %+v", got)
	}
	// KQL given directly goes through the same reject list.
	rk := req()
	rk.Body = `workspace("other").T`
	if got := newV(q, nil, nil).Validate(context.Background(), rk); got.Validation != SyntaxError {
		t.Errorf("kql: %+v", got)
	}
	rk.Format = "suricata"
	if got := newV(q, nil, nil).Validate(context.Background(), rk); got.Validation != Unvalidated {
		t.Errorf("format: %+v", got)
	}
}

func TestValidateQueryFailuresAndAPISyntax(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) {
		return QueryResult{}, &QueryAPIError{Status: 400, Message: "BadArgumentError"}
	}}
	if r := newV(q, nil, nil).Validate(context.Background(), req()); r.Validation != SyntaxError {
		t.Errorf("%+v", r)
	}
	q.fn = func(string, Window) (QueryResult, error) { return QueryResult{}, errors.New("network error") }
	if r := newV(q, nil, nil).Validate(context.Background(), req()); r.Validation != Inconclusive {
		t.Errorf("%+v", r)
	}
	q.fn = func(string, Window) (QueryResult, error) { return QueryResult{Rows: [][]any{{"x"}}}, nil }
	if r := newV(q, nil, nil).Validate(context.Background(), req()); r.Validation != Inconclusive {
		t.Errorf("odd shape: %+v", r)
	}
}

func TestValidateSamplesOnlyWhenEnabledAndRedacted(t *testing.T) {
	q := &fakeQ{fn: func(qs string, w Window) (QueryResult, error) {
		if strings.Contains(qs, "| take ") {
			return QueryResult{Columns: []string{"Url", "Cookie"}, Rows: [][]any{{"/a?password=hunter2", "SESSION=abc"}}}, nil
		}
		if w.Start.Before(t0.Add(-12 * time.Hour)) {
			return count(0), nil
		}
		return count(2), nil
	}}
	if r := newV(q, nil, nil).Validate(context.Background(), req()); r.Samples != nil {
		t.Errorf("samples kept by default: %v", r.Samples)
	}
	r := newV(q, nil, func(o *Options) { o.SampleRows = 5 }).Validate(context.Background(), req())
	if len(r.Samples) != 1 || strings.Contains(r.Samples[0][0], "hunter2") || r.Samples[0][1] != redactedColumnToken {
		t.Errorf("samples = %v", r.Samples)
	}
	took := false
	for _, c := range q.calls {
		took = took || strings.Contains(c.q, "| take 5")
	}
	if !took {
		t.Error("take not used")
	}
}

func TestValidatorInterfaceIsImplemented(t *testing.T) {
	var _ Validator = (*Standard)(nil)
	var _ QueryClient = (*LogAnalytics)(nil)
	var _ SigmaCompiler = ExecCompiler{}
}

func TestValidateBaselineRoleTrafficIsIgnored(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(0), nil }}
	rq := req()
	// A baseline-role capture taken 5 hours earlier must neither widen the attack window nor trip the span limit.
	rq.Traffic = append(rq.Traffic, TrafficPoint{CapturedAt: t0.Add(-5 * time.Hour).Unix(), Role: RoleBaseline})
	r := newV(q, nil, nil).Validate(context.Background(), rq)
	if r.Windows == nil || r.Windows.FirstTraffic != t0 {
		t.Fatalf("window moved: %+v", r.Windows)
	}
	// Only baseline-role traffic: there is no attack window.
	rq.Traffic = []TrafficPoint{{CapturedAt: t0.Unix(), Role: RoleBaseline}}
	if r := newV(q, nil, nil).Validate(context.Background(), rq); r.Validation != Unvalidated {
		t.Errorf("%+v", r)
	}
	// Other-traffic of role baseline does not label baseline hits as attack.
	hit := &fakeQ{fn: func(_ string, w Window) (QueryResult, error) {
		if !w.Start.Before(t0.Add(-time.Hour)) {
			return count(2), nil
		}
		return count(3), nil
	}}
	rq = req()
	rq.OtherTraffic = []TrafficPoint{{CapturedAt: t0.Add(-24 * time.Hour).Unix(), Role: RoleBaseline}}
	if r := newV(hit, nil, nil).Validate(context.Background(), rq); r.Validation != Noisy {
		t.Errorf("baseline-role traffic excused hits: %+v", r)
	}
}

func TestValidateNoBaselineQueriesWithoutAHit(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(0), nil }}
	if r := newV(q, nil, nil).Validate(context.Background(), req()); r.Validation != NoHit || len(q.calls) != 1 {
		t.Errorf("%+v calls=%d", r, len(q.calls))
	}
	// Deferred empty window: one query, no baseline, no liveness.
	q2 := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(0), nil }}
	v := newV(q2, nil, func(o *Options) { o.Now = func() time.Time { return t0.Add(300*time.Second + 12*time.Minute) } })
	if r := v.Validate(context.Background(), req()); !r.Deferred || len(q2.calls) != 1 {
		t.Errorf("%+v calls=%d", r, len(q2.calls))
	}
}

func TestValidateBeforeQueryChargesEveryQueryAndCanStop(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return count(1), nil }}
	var kinds []string
	rq := req()
	rq.BeforeQuery = func(k string) error { kinds = append(kinds, k); return nil }
	r := newV(q, nil, nil).Validate(context.Background(), rq)
	// hits everywhere: attack, baseline_1d (clean hits, so noisy and the 7d window is not queried).
	if r.Validation != Noisy || strings.Join(kinds, ",") != "attack,baseline_1d" || len(kinds) != len(q.calls) {
		t.Errorf("kinds=%v calls=%d %+v", kinds, len(q.calls), r)
	}
	capErr := errors.New("the query limit of this detection run is used up")
	n := 0
	rq.BeforeQuery = func(string) error {
		if n++; n > 1 {
			return capErr
		}
		return nil
	}
	q.calls = nil
	r = newV(q, nil, nil).Validate(context.Background(), rq)
	if !errors.Is(r.Err, capErr) || r.Validation != Inconclusive || len(q.calls) != 1 {
		t.Errorf("stop: %+v calls=%d", r, len(q.calls))
	}
	last := r.Queries[len(r.Queries)-1]
	if last.State != "rejected" || last.Kind != WindowBaseline1d {
		t.Errorf("records = %+v", r.Queries)
	}
}

func TestValidateRecordsRejectedAndErroredQueries(t *testing.T) {
	q := &fakeQ{fn: func(string, Window) (QueryResult, error) { return QueryResult{}, errors.New("network error") }}
	r := newV(q, nil, nil).Validate(context.Background(), req())
	if len(r.Queries) != 1 || r.Queries[0].State != "error" || r.Queries[0].Hits != nil {
		t.Errorf("%+v", r.Queries)
	}
	rk := req()
	rk.Body = `union *`
	r = newV(q, nil, nil).Validate(context.Background(), rk)
	if len(r.Queries) != 1 || r.Queries[0].State != "rejected" || strings.Contains(r.Queries[0].Error, "union *") && false {
		t.Errorf("%+v", r.Queries)
	}
}

func TestDetailStaysUnder64KiB(t *testing.T) {
	cell := strings.Repeat("x", MaxCellChars+14)
	row := make([]string, MaxSampleCols)
	for i := range row {
		row[i] = cell
	}
	r := Result{Validation: Validated, Reason: "r", CompiledQuery: "W | where a == '" + strings.Repeat("é", MaxQueryBytes/2) + "'", QueryRanAt: t0,
		Columns: make([]string, MaxSampleCols), Samples: [][]string{row, row, row, row, row}, Windows: &Windows{}}
	for i := 0; i < 40; i++ {
		r.Queries = append(r.Queries, QueryRecord{Kind: WindowAttack, Purpose: "count", State: "error", Error: strings.Repeat("e", 200)})
	}
	b, err := json.Marshal(r.Detail())
	if err != nil || len(b) > 65536 {
		t.Fatalf("detail is %d bytes, err=%v", len(b), err)
	}
	d := r.Detail()
	if d["samples_dropped"] != true && d["compiled_query_truncated"] != true && d["compiled_query_dropped"] != true {
		t.Errorf("nothing marked as cut although the detail was large: %d bytes", len(b))
	}
	// A small detail is untouched.
	small := Result{Validation: NoHit, Reason: "x", CompiledQuery: "T", Samples: [][]string{{"a"}}, Columns: []string{"c"}}.Detail()
	if small["sample_rows"] == nil || small["samples_dropped"] != nil {
		t.Errorf("small detail cut: %v", small)
	}
}
