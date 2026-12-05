package detectvalidate

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Validation outcomes: the rule validation values that this package can produce.
const (
	Validated    = "validated"
	Noisy        = "noisy"
	NoHit        = "no_hit"
	TelemetryGap = "telemetry_gap"
	SyntaxError  = "syntax_error"
	Unvalidated  = "unvalidated"
	Inconclusive = "inconclusive"

	FormatSigma = "sigma"
	FormatKQL   = "kql"

	// DetailMaxBytes keeps Detail() under the 65536 byte checks of validation_detail and
	// the per-query detail column with room for the caller's own keys.
	DetailMaxBytes = 56 << 10
	detailQueryMax = 8 << 10

	maxKnownPerBaseline = 3
	reasonDeferred      = "validation deferred: the window is too recent for the telemetry to have been ingested"
)

// RoleBaseline is the binding role of traffic that is a clean comparison, not part of the attack. It never defines an
// attack window and never counts as a known attack window.
const RoleBaseline = "baseline"

// TrafficPoint is one bound traffic snapshot as the stored detection snapshot holds it.
type TrafficPoint struct {
	CapturedAt int64  // Unix seconds (traffic_evidence_snapshots.captured_at)
	Role       string // finding_traffic_bindings.role: proof, verification, supporting or baseline
}

func attackTimes(ts []TrafficPoint) []int64 {
	var out []int64
	for _, t := range ts {
		if t.Role != RoleBaseline {
			out = append(out, t.CapturedAt)
		}
	}
	return out
}

// Query kinds, the window kinds of the per-query result rows.
const KindLiveness = "liveness"

// Request is everything the engine hands to the validator. It carries no timestamp chosen by a model: the times are
// capture times of bound traffic, read from the stored snapshot.
type Request struct {
	// Format is "sigma" or "kql"; Body is the rule.
	Format string
	Body   string
	// Traffic is the finding's bound traffic. Points with role "baseline" are ignored: a baseline capture taken
	// hours earlier would stretch the attack window.
	Traffic []TrafficPoint
	// OtherTraffic is the bound traffic of other findings of the same task. Baseline hits inside its capture times
	// (padded) are labelled as known attack windows, not counted against the rule. Role "baseline" is ignored.
	OtherTraffic []TrafficPoint
	// DataSource names the rule's log source (the rule's data_source column). With a liveness query configured for it
	// an empty attack window is told apart: telemetry_gap (the source saw nothing at all) or no_hit.
	DataSource string
	// BeforeQuery, when set, is called before every query with the window kind (attack, baseline_1d, baseline_7d or
	// liveness). The engine charges its per-run query cap here (db.IncrementDetectionQueries); a non-nil error stops
	// the validation without sending that query, and is returned as Result.Err.
	BeforeQuery func(kind string) error
}

// QueryRecord is one query the validator made or refused, for the per-query result rows.
type QueryRecord struct {
	Kind    string `json:"kind"`    // attack, baseline_1d, baseline_7d or liveness
	Purpose string `json:"purpose"` // count, known_window, sample or liveness
	State   string `json:"state"`   // ok, error or rejected
	Hits    *int   `json:"hits,omitempty"`
	Error   string `json:"error,omitempty"` // a short reason, never the query text
}

// BaselineResult is the count of one baseline window.
type BaselineResult struct {
	Kind string `json:"kind"`
	// Hits are all hits in the window; InKnownAttackWindows of them fall inside known attack windows of the task;
	// Clean is the rest. Contaminated says some known attack window overlaps this baseline.
	Hits                 int  `json:"hits"`
	InKnownAttackWindows int  `json:"in_known_attack_windows"`
	Clean                int  `json:"clean"`
	Contaminated         bool `json:"contaminated"`
}

// Result is the outcome of one validation. It holds counts and a reason, and rows only when the operator enabled
// samples. Detail() is the JSON-ready form for validation_detail.
type Result struct {
	Validation string // one of the constants above
	Reason     string // one line, safe to show

	CompiledQuery string

	PositiveHits int
	Baselines    []BaselineResult
	// BaselineHits and BaselineHitsClean are the worst baseline, for the rule's baseline_hits column.
	BaselineHits      int
	BaselineHitsClean int

	Windows   *Windows
	Ingestion *IngestionStatus
	// Deferred is true when nothing was decided because the telemetry may not have arrived; NotBefore is when to
	// try again.
	Deferred   bool
	NotBefore  time.Time
	QueryRanAt time.Time

	Queries []QueryRecord
	Samples [][]string // only with samples enabled, redacted and capped
	Columns []string

	// Err is the BeforeQuery error that stopped the validation, if any. It is not part of Detail.
	Err error
}

// Detail is the validation_detail JSON: windows, timing, counts, labels. Counts only unless samples are enabled. It
// is bounded by DetailMaxBytes: samples are dropped first, then the compiled query is truncated, and the detail says
// which.
func (r Result) Detail() map[string]any {
	d := map[string]any{"validation": r.Validation, "reason": r.Reason}
	if r.CompiledQuery != "" {
		d["compiled_query"] = r.CompiledQuery
	}
	if r.Windows != nil {
		d["windows"] = map[string]any{"attack": r.Windows.Attack, "baseline_1d": r.Windows.Baseline1d, "baseline_7d": r.Windows.Baseline7d}
	}
	if r.Ingestion != nil {
		d["ingestion"] = r.Ingestion
	}
	if !r.QueryRanAt.IsZero() {
		d["query_ran_at"] = r.QueryRanAt.UTC().Format(time.RFC3339)
		d["positive_hits"] = r.PositiveHits
		d["baselines"] = r.Baselines
	}
	if r.Deferred {
		d["deferred"] = true
		d["not_before"] = r.NotBefore.UTC().Format(time.RFC3339)
	}
	if len(r.Queries) > 0 {
		d["queries"] = r.Queries
	}
	if len(r.Samples) > 0 {
		d["columns"], d["sample_rows"] = r.Columns, r.Samples
	}
	size := func() int { b, _ := json.Marshal(d); return len(b) }
	if size() > DetailMaxBytes {
		delete(d, "columns")
		delete(d, "sample_rows")
		d["samples_dropped"] = true
	}
	if q, ok := d["compiled_query"].(string); ok && size() > DetailMaxBytes {
		q, _ = cutUTF8(q, detailQueryMax)
		d["compiled_query"], d["compiled_query_truncated"] = q, true
	}
	if size() > DetailMaxBytes {
		delete(d, "compiled_query")
		d["compiled_query_dropped"] = true
	}
	return d
}

// cutUTF8 cuts s to at most max bytes at a character boundary.
func cutUTF8(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max], true
}

// Validator is the narrow interface the detection engine calls.
type Validator interface {
	// Enabled reports whether validation is configured. When false, Validate returns Unvalidated with the reason
	// "validation workspace not configured" and no query is made.
	Enabled() bool
	Validate(ctx context.Context, req Request) Result
}

// Options are the tunables of the standard validator.
type Options struct {
	Windows WindowConfig
	// MinAge is the ingestion delay: no query before the last bound traffic is this old (default 10 minutes; the
	// right value is the lab's measured delay).
	MinAge time.Duration
	// GapGrace is how long after the last bound traffic an empty attack window is still treated as "not yet
	// ingested" and deferred instead of judged (default 2 x MinAge).
	GapGrace time.Duration
	// SampleRows is the number of redacted sample rows kept from the attack window; 0 (default) is counts only.
	SampleRows int
	// NoisyThreshold: clean baseline hits above this make a rule noisy (default 0).
	NoisyThreshold int
	// Liveness maps a data source to a KQL query that selects any row of its table (for example "W3CIISLog"). It
	// is operator configuration, checked with ValidateKQL, and run over the attack window only.
	Liveness map[string]string
	Now      func() time.Time
}

// Standard validates through a SigmaCompiler and a QueryClient.
type Standard struct {
	Compiler SigmaCompiler
	Client   QueryClient // nil: not configured
	Opt      Options
}

// IngestDelay is the ingestion delay (MinAge): the automatic detection trigger does not start a run before it.
func (s *Standard) IngestDelay() time.Duration { return s.Opt.MinAge }

// NewStandard fills the defaults.
func NewStandard(c SigmaCompiler, q QueryClient, o Options) *Standard {
	if o.Windows.Pad == 0 && o.Windows.MaxSpan == 0 {
		o.Windows = DefaultWindowConfig()
	}
	if o.MinAge <= 0 {
		o.MinAge = 10 * time.Minute
	}
	if o.GapGrace <= 0 {
		o.GapGrace = 2 * o.MinAge
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if c == nil {
		c = UnavailableCompiler{}
	}
	return &Standard{Compiler: c, Client: q, Opt: o}
}

func (s *Standard) Enabled() bool { return s.Client != nil }

func unval(reason string) Result { return Result{Validation: Unvalidated, Reason: reason} }

// run is one validation in progress: it keeps the query records.
type run struct {
	s   *Standard
	ctx context.Context
	req Request
	res *Result
}

// query makes one counted query: BeforeQuery first, then the client, and a record either way.
func (r *run) query(kind, purpose, kql string, w Window) (QueryResult, error) {
	rec := QueryRecord{Kind: kind, Purpose: purpose}
	if r.req.BeforeQuery != nil {
		if err := r.req.BeforeQuery(kind); err != nil {
			r.res.Err = err
			rec.State, rec.Error = "rejected", "stopped before the query: "+scrubReason(err.Error())
			r.res.Queries = append(r.res.Queries, rec)
			return QueryResult{}, err
		}
	}
	out, err := r.s.Client.Query(r.ctx, kql, w)
	if err != nil {
		rec.State, rec.Error = "error", scrubReason(err.Error())
		var rj *RejectError
		if errors.As(err, &rj) {
			rec.State = "rejected"
		}
	} else {
		rec.State = "ok"
	}
	r.res.Queries = append(r.res.Queries, rec)
	return out, err
}

// count runs the count form of kql (one pipe stage appended after a newline, which also ends a trailing line
// comment) and records the hits.
func (r *run) count(kind, purpose, kql string, w Window) (int, error) {
	out, err := r.query(kind, purpose, kql+"\n| count", w)
	if err != nil {
		return 0, err
	}
	n, err := countFrom(out)
	if err != nil {
		r.res.Queries[len(r.res.Queries)-1].State = "error"
		r.res.Queries[len(r.res.Queries)-1].Error = err.Error()
		return 0, err
	}
	r.res.Queries[len(r.res.Queries)-1].Hits = &n
	return n, nil
}

func scrubReason(s string) string {
	s = RedactCell(strings.Join(strings.Fields(s), " "))
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.ToValidUTF8(s, "")
}

// Validate runs the whole procedure. Order matters: nothing that can be decided offline reaches the network, and a
// query whose result would be thrown away is not made. The checks are: configured, size, windows (no traffic means
// no window), compile, reject list, ingestion delay, then the attack count; an empty attack window is judged (or
// deferred) without any baseline query, and a baseline is only counted for a rule that hit.
func (s *Standard) Validate(ctx context.Context, req Request) Result {
	if !s.Enabled() {
		return unval("validation workspace not configured")
	}
	if len(req.Body) > MaxSigmaBytes {
		return Result{Validation: SyntaxError, Reason: "the rule is too large"}
	}
	ws, err := ComputeWindows(attackTimes(req.Traffic), s.Opt.Windows)
	if err != nil {
		return unval(err.Error())
	}
	res := Result{Windows: &ws}

	var kql string
	switch req.Format {
	case FormatKQL:
		kql = strings.TrimSpace(req.Body)
	case FormatSigma:
		k, cerr := s.Compiler.Compile(ctx, req.Body)
		var ce *CompileError
		switch {
		case errors.As(cerr, &ce):
			res.Validation, res.Reason = SyntaxError, ce.Message
			return res
		case errors.Is(cerr, ErrCompilerUnavailable):
			res.Validation, res.Reason = Unvalidated, ErrCompilerUnavailable.Error()
			return res
		case cerr != nil:
			res.Validation, res.Reason = Inconclusive, cerr.Error()
			return res
		}
		kql = k
	default:
		res.Validation, res.Reason = Unvalidated, "unsupported format for validation (only sigma and kql)"
		return res
	}
	res.CompiledQuery = kql
	if rerr := ValidateKQL(kql); rerr != nil {
		res.Validation, res.Reason = SyntaxError, rerr.Error()
		res.Queries = append(res.Queries, QueryRecord{Kind: WindowAttack, Purpose: "count", State: "rejected", Error: scrubReason(rerr.Error())})
		return res
	}

	now := s.Opt.Now()
	ing := CheckIngestion(ws, now, s.Opt.MinAge)
	res.Ingestion = &ing
	if !ing.Ready {
		res.Validation, res.Reason, res.Deferred, res.NotBefore = Inconclusive, reasonDeferred, true, ing.NotBefore
		return res
	}

	r := &run{s: s, ctx: ctx, req: req, res: &res}
	fail := func(err error) Result {
		res.Validation = Inconclusive
		var api *QueryAPIError
		if errors.As(err, &api) && api.IsSyntax() {
			res.Validation = SyntaxError
		}
		res.Reason = scrubReason(err.Error())
		return res
	}

	res.QueryRanAt = now
	pos, err := r.count(WindowAttack, "count", kql, ws.Attack)
	if err != nil {
		return fail(err)
	}
	res.PositiveHits = pos

	if pos == 0 {
		if ing.AgeSeconds < int64(s.Opt.GapGrace/time.Second) {
			res.Validation, res.Deferred, res.NotBefore = Inconclusive, true, ws.LastTraffic.Add(s.Opt.GapGrace)
			res.Reason = "no rows in the attack window yet, and the window is recent; try again after the ingestion delay"
			return res
		}
		if silent, err := r.sourceSilent(req.DataSource, ws); err != nil {
			return fail(err)
		} else if silent {
			res.Validation, res.Reason = TelemetryGap, "the attack window holds no rows of the rule's table at all: the log source did not see the attack"
			return res
		}
		res.Validation, res.Reason = NoHit, "the rule did not fire in the attack window"
		return res
	}

	if s.Opt.SampleRows > 0 {
		// A failed sample query costs only the sample.
		if out, err := r.query(WindowAttack, "sample", kql+"\n| take "+strconv.Itoa(min(s.Opt.SampleRows, MaxSampleRowsHard)), ws.Attack); err == nil {
			res.Columns, res.Samples = out.Columns, SampleRows(out.Columns, out.Rows, s.Opt.SampleRows)
		} else if res.Err != nil {
			return fail(res.Err)
		}
	}

	known, _ := KnownWindows(attackTimes(req.OtherTraffic), s.Opt.Windows.Pad, 0)
	noisy := false
	for _, bw := range []struct {
		kind string
		w    Window
	}{{WindowBaseline1d, ws.Baseline1d}, {WindowBaseline7d, ws.Baseline7d}} {
		b, err := r.baseline(kql, bw.kind, bw.w, known)
		if err != nil {
			return fail(err)
		}
		res.Baselines = append(res.Baselines, b)
		res.BaselineHits = max(res.BaselineHits, b.Hits)
		res.BaselineHitsClean = max(res.BaselineHitsClean, b.Clean)
		if b.Clean > s.Opt.NoisyThreshold {
			noisy = true
			break // the verdict is decided; the other window would only cost a query
		}
	}
	if noisy {
		res.Validation, res.Reason = Noisy, "the rule also fires in a baseline window outside known attack windows"
		return res
	}
	res.Validation, res.Reason = Validated, "hits in the attack window, none in the baselines outside known attack windows"
	for _, b := range res.Baselines {
		if b.InKnownAttackWindows > 0 {
			res.Reason += " (baseline hits inside known attack windows of this task were not counted)"
			break
		}
	}
	return res
}

// baseline counts one baseline window and how many of its hits fall inside known attack windows: one query for the
// total and, when it is not zero, one per overlapping known window (at most maxKnownPerBaseline; windows beyond that
// are treated as clean, the safe direction: a rule is not excused by windows that were not checked).
func (r *run) baseline(kql, kind string, w Window, known []Window) (BaselineResult, error) {
	b := BaselineResult{Kind: kind}
	var overlaps []Window
	for _, kw := range known {
		if ov, ok := intersect(kw, w); ok {
			overlaps = append(overlaps, ov)
		}
	}
	b.Contaminated = len(overlaps) > 0
	t, err := r.count(kind, "count", kql, w)
	if err != nil {
		return b, err
	}
	b.Hits = t
	if t > 0 {
		if len(overlaps) > maxKnownPerBaseline {
			overlaps = overlaps[:maxKnownPerBaseline]
		}
		for _, ov := range overlaps {
			h, err := r.count(kind, "known_window", kql, ov)
			if err != nil {
				return b, err
			}
			b.InKnownAttackWindows += h
		}
		b.InKnownAttackWindows = min(b.InKnownAttackWindows, t)
	}
	b.Clean = b.Hits - b.InKnownAttackWindows
	return b, nil
}

// sourceSilent reports whether the rule's data source holds no row at all in the attack window. It needs a
// liveness query for the source in the configuration (the table name comes from the lab's mapping, not from the
// rule); without one the answer is "unknown" and an empty window is no_hit, never a telemetry gap by guesswork.
func (r *run) sourceSilent(source string, ws Windows) (bool, error) {
	q, ok := r.s.Opt.Liveness[source]
	if !ok || ValidateKQL(q) != nil {
		return false, nil
	}
	n, err := r.count(KindLiveness, "liveness", q, ws.Attack)
	if err != nil {
		return false, err
	}
	return n == 0, nil
}

func countFrom(r QueryResult) (int, error) {
	if len(r.Rows) != 1 || len(r.Rows[0]) < 1 {
		return 0, errors.New("count query returned an unexpected shape")
	}
	switch v := r.Rows[0][0].(type) {
	case float64:
		if v < 0 || v > 1<<31 {
			return 0, errors.New("count out of range")
		}
		return int(v), nil
	case int:
		return v, nil
	}
	return 0, errors.New("count query returned a non-numeric value")
}
