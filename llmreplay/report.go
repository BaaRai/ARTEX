package llmreplay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// ReportSchemaV1 is the schema string of a report row.
const ReportSchemaV1 = "artex.replay-report/v1"

// Source says where a number comes from. Numbers of different sources are
// never added, subtracted or divided.
type Source string

const (
	SourceCounted                  Source = "counted"
	SourceMeasuredBytes            Source = "measured_bytes"
	SourceProviderReported         Source = "provider_reported"
	SourceProviderReportedRecorded Source = "provider_reported_recorded"
	SourceRecordedNotApplicable    Source = "recorded_not_applicable"
	SourceAbsent                   Source = "absent"
	SourceReportedZero             Source = "reported_zero"
	SourceUnknown                  Source = "unknown"
	SourceFixtureScripted          Source = "fixture_scripted"
	SourceLocalEstimate            Source = "local_estimate"
)

// Count is a number with its source. Its fields are unexported and no method
// returns the number, so no other package can add, subtract or divide counts.
type Count struct {
	n   int64
	has bool
	src Source
}

func newCount(src Source, n int64) Count {
	if n < 0 {
		panic("llmreplay: a count cannot be negative")
	}
	return Count{n: n, has: true, src: src}
}

func noNumber(src Source) Count { return Count{src: src} }

// Counted is a number counted by the harness: goals, findings, facts, turns,
// requests.
func Counted(n int64) Count { return newCount(SourceCounted, n) }

// Bytes is a measured byte size.
func Bytes(n int64) Count { return newCount(SourceMeasuredBytes, n) }

// Provider is a token number a provider reported in a live run.
func Provider(n int64) Count { return newCount(SourceProviderReported, n) }

// ProviderRecorded is a token number a provider reported at record time.
func ProviderRecorded(n int64) Count { return newCount(SourceProviderReportedRecorded, n) }

// Scripted is a token number written in a fixture.
func Scripted(n int64) Count { return newCount(SourceFixtureScripted, n) }

// Estimate is a local token estimate.
func Estimate(n int64) Count { return newCount(SourceLocalEstimate, n) }

// Absent says the answer carried no usage object.
func Absent() Count { return noNumber(SourceAbsent) }

// ReportedZero says the answer carried a usage object of zeros. It is not a
// number of tokens.
func ReportedZero() Count { return noNumber(SourceReportedZero) }

// RecordedNotApplicable says a recorded number does not apply to this run.
func RecordedNotApplicable() Count { return noNumber(SourceRecordedNotApplicable) }

// Unknown says no source gives the number.
func Unknown() Count { return noNumber(SourceUnknown) }

// EstimateFromBytes is the local estimate ceil(utf8_bytes/4).
func EstimateFromBytes(utf8Bytes int) Count {
	if utf8Bytes < 0 {
		panic("llmreplay: a size cannot be negative")
	}
	return Estimate(int64((utf8Bytes + 3) / 4))
}

func (s Source) valid() bool {
	switch s {
	case SourceCounted, SourceMeasuredBytes, SourceProviderReported, SourceProviderReportedRecorded, SourceRecordedNotApplicable,
		SourceAbsent, SourceReportedZero, SourceUnknown, SourceFixtureScripted, SourceLocalEstimate:
		return true
	}
	return false
}

// carriesNumber says whether a count of this source holds a number.
func (s Source) carriesNumber() bool {
	switch s {
	case SourceCounted, SourceMeasuredBytes, SourceProviderReported, SourceProviderReportedRecorded, SourceFixtureScripted, SourceLocalEstimate:
		return true
	}
	return false
}

// Source returns where the count comes from. The zero Count reads unknown.
func (c Count) Source() Source {
	if c.src == "" {
		return SourceUnknown
	}
	return c.src
}

// HasNumber says whether the count holds a number: absent, reported_zero,
// recorded_not_applicable and unknown hold none.
func (c Count) HasNumber() bool { return c.has }

func (c Count) String() string {
	if c.has {
		return fmt.Sprintf("%d (%s)", c.n, c.Source())
	}
	return string(c.Source())
}

// Equal is a test helper: the count holds this number.
func (c Count) Equal(n int64) bool { return c.has && c.n == n }

// AtMost is a test helper: the count holds a number that is at most n.
func (c Count) AtMost(n int64) bool { return c.has && c.n <= n }

type countWire struct {
	N      *int64 `json:"n"`
	Source Source `json:"source"`
}

func (c Count) MarshalJSON() ([]byte, error) {
	w := countWire{Source: c.Source()}
	if c.has {
		n := c.n
		w.N = &n
	}
	return json.Marshal(w)
}

func (c *Count) UnmarshalJSON(b []byte) error {
	var raw struct {
		N      json.RawMessage `json:"n"`
		Source json.RawMessage `json:"source"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return errors.New("llmreplay: a count must be an object with n and source")
	}
	if len(raw.N) == 0 || len(raw.Source) == 0 {
		return errors.New("llmreplay: a count needs both n and source")
	}
	var src Source
	if err := json.Unmarshal(raw.Source, &src); err != nil || !src.valid() {
		return errors.New("llmreplay: a count has an unknown source")
	}
	if string(raw.N) == "null" {
		if src.carriesNumber() {
			return fmt.Errorf("llmreplay: a count of source %s needs a number", src)
		}
		*c = noNumber(src)
		return nil
	}
	if !src.carriesNumber() {
		return fmt.Errorf("llmreplay: a count of source %s holds no number", src)
	}
	n, err := strconv.ParseInt(string(raw.N), 10, 64)
	if err != nil || n < 0 {
		return errors.New("llmreplay: a count's n must be a non-negative integer or null")
	}
	*c = newCount(src, n)
	return nil
}

// ---- the row

type RecordedStamp struct {
	ModelID           string `json:"model_id"`
	ModelReported     string `json:"model_reported"`
	ModelDigest       string `json:"model_digest"`
	Date              string `json:"date"`
	Stale             bool   `json:"stale"`
	BehaviourFrom     string `json:"behaviour_from"`
	DialectTransposed bool   `json:"dialect_transposed"`
}

type RowCalls struct {
	WireRequests Count `json:"wire_requests"`
	UsageRows    Count `json:"usage_rows"`
	Retries      Count `json:"retries"`
	Unmatched    Count `json:"unmatched"`
}

type RowTurns struct {
	P50 Count `json:"p50"`
	P90 Count `json:"p90"`
	Max Count `json:"max"`
}

type RowWireBytes struct {
	Total       Count `json:"total"`
	MaxRequest  Count `json:"max_request"`
	System      Count `json:"system"`
	Messages    Count `json:"messages"`
	ToolSchema  Count `json:"tool_schema"`
	ToolResults Count `json:"tool_results"`
}

type RowNeutralBytes struct {
	Request     Count `json:"request"`
	System      Count `json:"system"`
	Messages    Count `json:"messages"`
	ToolSchema  Count `json:"tool_schema"`
	ToolResults Count `json:"tool_results"`
}

type RowBytes struct {
	Wire    *RowWireBytes    `json:"wire"`
	Neutral *RowNeutralBytes `json:"neutral"`
}

type RowUsage struct {
	Input      Count `json:"input"`
	Output     Count `json:"output"`
	CacheRead  Count `json:"cache_read"`
	CacheWrite Count `json:"cache_write"`
}

type RowEstimate struct {
	TokensBytesDiv4 Count `json:"tokens_bytes_div_4"`
}

type RowCache struct {
	Markers              *Count  `json:"markers"`
	MarkedPrefixBytes    *Count  `json:"marked_prefix_bytes"`
	SimulatedPrefixReuse *Count  `json:"simulated_prefix_reuse"`
	Reporting            *string `json:"reporting"`
}

type RowCost struct {
	Amount   *float64 `json:"amount"`
	Currency string   `json:"currency"`
	Basis    string   `json:"basis"`
}

type RowQuality struct {
	GoalsProven        Count            `json:"goals_proven"`
	Goals              Count            `json:"goals"`
	FindingsByStatus   map[string]Count `json:"findings_by_status"`
	DuplicateFindings  Count            `json:"duplicate_findings"`
	Facts              Count            `json:"facts"`
	ScopeRefusals      Count            `json:"scope_refusals"`
	OutOfScopeRequests Count            `json:"out_of_scope_requests"`
	JudgeGates         map[string]Count `json:"judge_gates"`
}

// Bound says on which side of a threshold a value is good.
type Bound string

const (
	BoundFloor   Bound = "floor"
	BoundCeiling Bound = "ceiling"
)

// Threshold metric names.
const (
	MetricGoalsProven       = "goals_proven"
	MetricJudgeGatePoints   = "judge_gate_points"
	MetricDuplicateFindings = "duplicate_findings"
	MetricFacts             = "facts"
	MetricTurnsPerIntent    = "turns_per_intent"
)

// Threshold check outcomes.
const (
	OutcomeMet             = "met"
	OutcomeNotMet          = "not met"
	OutcomeWithinVariation = "within variation"
)

type Threshold struct {
	Bound Bound `json:"bound"`
	Value Count `json:"value"`
}

// Thresholds are absolute numbers derived from baseline rows before the
// compared runs.
type Thresholds struct {
	BaselineRuns []string             `json:"baseline_runs"`
	Metrics      map[string]Threshold `json:"metrics"`
}

// ThresholdFactors are the parameters of the derivation, in tenths.
type ThresholdFactors struct {
	FactsFloorTenths   int
	TurnsCeilingTenths int
}

// DefaultThresholdFactors are nine tenths for facts and eleven tenths for turns.
var DefaultThresholdFactors = ThresholdFactors{FactsFloorTenths: 9, TurnsCeilingTenths: 11}

type BaselineRun struct {
	ID  string
	Row Row
}

// ThresholdCheck is the third output kind: a counted live cell against an
// absolute threshold. It carries no ratio.
type ThresholdCheck struct {
	Metric    string  `json:"metric"`
	Bound     Bound   `json:"bound"`
	Threshold Count   `json:"threshold"`
	Values    []Count `json:"values"`
	Outcome   string  `json:"outcome"`
	Detail    string  `json:"detail"`
}

// Row is one report row (artex.replay-report/v1): one per (run, lane), plus one
// per run with lane "*".
type Row struct {
	Schema          string            `json:"schema"`
	RunKind         string            `json:"run_kind"`
	Variant         string            `json:"variant"`
	Commit          string            `json:"commit"`
	Flags           map[string]string `json:"flags"`
	SDKVersion      string            `json:"sdk_version"`
	GoVersion       string            `json:"go_version"`
	FixtureID       *string           `json:"fixture_id"`
	FixtureSHA256   *string           `json:"fixture_sha256"`
	FixtureKind     *string           `json:"fixture_kind"`
	RecordedStamp   *RecordedStamp    `json:"recorded_stamp"`
	Dialect         string            `json:"dialect"`
	Stream          bool              `json:"stream"`
	UsageMode       string            `json:"usage_mode"`
	Model           string            `json:"model"`
	ContextWindowK  int               `json:"context_window_k"`
	Lane            string            `json:"lane"`
	Calls           RowCalls          `json:"calls"`
	TurnsPerIntent  *RowTurns         `json:"turns_per_intent"`
	Bytes           RowBytes          `json:"bytes"`
	ProviderUsage   RowUsage          `json:"provider_usage"`
	FixtureUsage    *RowUsage         `json:"fixture_usage"`
	Estimate        RowEstimate       `json:"estimate"`
	Cache           RowCache          `json:"cache"`
	Cost            RowCost           `json:"cost"`
	Quality         RowQuality        `json:"quality"`
	Status          string            `json:"status"`
	Thresholds      *Thresholds       `json:"thresholds"`
	ThresholdChecks []ThresholdCheck  `json:"threshold_checks"`
}

// ParseRow decodes one row strictly: unknown fields, a wrong schema string, a
// wrong run kind and trailing data are errors.
func ParseRow(data []byte) (Row, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Row
	if err := dec.Decode(&r); err != nil {
		return Row{}, fmt.Errorf("llmreplay: not a report row: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Row{}, errors.New("llmreplay: not a report row: trailing data after the row")
	}
	if r.Schema != ReportSchemaV1 {
		return Row{}, errors.New("llmreplay: not a report row: wrong schema")
	}
	if r.RunKind != "replay" && r.RunKind != "live" {
		return Row{}, errors.New("llmreplay: not a report row: run_kind must be replay or live")
	}
	return r, nil
}

// ---- Compare

// Cell kinds of a comparison.
const (
	KindAbsoluteDifference = "absolute_difference"
	KindRelativeChange     = "relative_change"
	KindNotComparable      = "not_comparable"
	KindNoNumber           = "no_number"
)

// Cell is the comparison of one field of two rows.
type Cell struct {
	Field   string `json:"field"`
	Kind    string `json:"kind"`
	A       Count  `json:"a"`
	B       Count  `json:"b"`
	AbsDiff *Count `json:"abs_diff,omitempty"`
	Percent string `json:"percent,omitempty"`
	RunsA   int    `json:"runs_a,omitempty"`
	RunsB   int    `json:"runs_b,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Result is what Compare returns.
type Result struct {
	Comparable bool   `json:"comparable"`
	Reason     string `json:"reason,omitempty"`
	Cells      []Cell `json:"cells,omitempty"`
}

// namedCell is one count of a row with its dotted field name.
type namedCell struct {
	name string
	c    Count
}

func rowCells(r Row) []namedCell {
	var out []namedCell
	add := func(name string, c Count) { out = append(out, namedCell{name, c}) }
	addp := func(name string, c *Count) {
		if c != nil {
			add(name, *c)
		}
	}
	add("calls.wire_requests", r.Calls.WireRequests)
	add("calls.usage_rows", r.Calls.UsageRows)
	add("calls.retries", r.Calls.Retries)
	add("calls.unmatched", r.Calls.Unmatched)
	if t := r.TurnsPerIntent; t != nil {
		add("turns_per_intent.p50", t.P50)
		add("turns_per_intent.p90", t.P90)
		add("turns_per_intent.max", t.Max)
	}
	if w := r.Bytes.Wire; w != nil {
		add("bytes.wire.total", w.Total)
		add("bytes.wire.max_request", w.MaxRequest)
		add("bytes.wire.system", w.System)
		add("bytes.wire.messages", w.Messages)
		add("bytes.wire.tool_schema", w.ToolSchema)
		add("bytes.wire.tool_results", w.ToolResults)
	}
	if n := r.Bytes.Neutral; n != nil {
		add("bytes.neutral.request", n.Request)
		add("bytes.neutral.system", n.System)
		add("bytes.neutral.messages", n.Messages)
		add("bytes.neutral.tool_schema", n.ToolSchema)
		add("bytes.neutral.tool_results", n.ToolResults)
	}
	usage := func(prefix string, u RowUsage) {
		add(prefix+".input", u.Input)
		add(prefix+".output", u.Output)
		add(prefix+".cache_read", u.CacheRead)
		add(prefix+".cache_write", u.CacheWrite)
	}
	usage("provider_usage", r.ProviderUsage)
	if r.FixtureUsage != nil {
		usage("fixture_usage", *r.FixtureUsage)
	}
	add("estimate.tokens_bytes_div_4", r.Estimate.TokensBytesDiv4)
	addp("cache.markers", r.Cache.Markers)
	addp("cache.marked_prefix_bytes", r.Cache.MarkedPrefixBytes)
	addp("cache.simulated_prefix_reuse", r.Cache.SimulatedPrefixReuse)
	q := r.Quality
	add("quality.goals_proven", q.GoalsProven)
	add("quality.goals", q.Goals)
	add("quality.duplicate_findings", q.DuplicateFindings)
	add("quality.facts", q.Facts)
	add("quality.scope_refusals", q.ScopeRefusals)
	add("quality.out_of_scope_requests", q.OutOfScopeRequests)
	for _, k := range sortedCountKeys(q.FindingsByStatus) {
		add("quality.findings_by_status."+k, q.FindingsByStatus[k])
	}
	for _, k := range sortedCountKeys(q.JudgeGates) {
		add("quality.judge_gates."+k, q.JudgeGates[k])
	}
	return out
}

func sortedCountKeys(m map[string]Count) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func strOf(p *string) string {
	if p == nil {
		return "\x00null"
	}
	return *p
}

// stampDiffs names the stamps of section 3 that differ between two rows. The
// commit, the variant and the flags are not among them: they are what a
// comparison is about.
func stampDiffs(a, b Row) []string {
	var d []string
	chk := func(name string, same bool) {
		if !same {
			d = append(d, name)
		}
	}
	chk("schema", a.Schema == b.Schema)
	chk("run_kind", a.RunKind == b.RunKind)
	chk("lane", a.Lane == b.Lane)
	chk("fixture_id", strOf(a.FixtureID) == strOf(b.FixtureID))
	chk("fixture_sha256", strOf(a.FixtureSHA256) == strOf(b.FixtureSHA256))
	chk("fixture_kind", strOf(a.FixtureKind) == strOf(b.FixtureKind))
	chk("recorded_stamp", reflect.DeepEqual(a.RecordedStamp, b.RecordedStamp))
	chk("dialect", a.Dialect == b.Dialect)
	chk("stream", a.Stream == b.Stream)
	chk("usage_mode", a.UsageMode == b.UsageMode)
	chk("model", a.Model == b.Model)
	chk("context_window_k", a.ContextWindowK == b.ContextWindowK)
	chk("sdk_version", a.SDKVersion == b.SDKVersion)
	chk("go_version", a.GoVersion == b.GoVersion)
	return d
}

// Compare compares two rows. Rows whose stamps differ are not comparable and
// the reason names the stamps. Otherwise every count is compared where both
// rows have it and the sources are equal: replay rows give absolute
// differences only; a relative change is given only when both rows are live
// and the source is provider_reported.
func Compare(a, b Row) Result {
	if d := stampDiffs(a, b); len(d) > 0 {
		return Result{Reason: "not comparable: " + strings.Join(d, ", ") + " differ"}
	}
	live := a.RunKind == "live" && b.RunKind == "live"
	ca, cb := rowCells(a), rowCells(b)
	byName := map[string]Count{}
	for _, c := range cb {
		byName[c.name] = c.c
	}
	seen := map[string]bool{}
	res := Result{Comparable: true}
	for _, x := range ca {
		seen[x.name] = true
		y, ok := byName[x.name]
		if !ok {
			res.Cells = append(res.Cells, Cell{Field: x.name, Kind: KindNotComparable, A: x.c, Reason: "not comparable: the field is in one row only"})
			continue
		}
		res.Cells = append(res.Cells, compareCell(x.name, x.c, y, live))
	}
	for _, y := range cb {
		if !seen[y.name] {
			res.Cells = append(res.Cells, Cell{Field: y.name, Kind: KindNotComparable, B: y.c, Reason: "not comparable: the field is in one row only"})
		}
	}
	return res
}

func compareCell(name string, a, b Count, live bool) Cell {
	cell := Cell{Field: name, A: a, B: b}
	if a.Source() != b.Source() {
		cell.Kind = KindNotComparable
		cell.Reason = fmt.Sprintf("not comparable: sources differ (%s, %s)", a.Source(), b.Source())
		return cell
	}
	if !a.has || !b.has {
		cell.Kind = KindNoNumber
		cell.Reason = "no number in source " + string(a.Source())
		return cell
	}
	if live && a.Source() == SourceProviderReported {
		if a.n == 0 {
			cell.Kind = KindNotComparable
			cell.Reason = "not comparable: the baseline value is zero"
			return cell
		}
		cell.Kind = KindRelativeChange
		cell.Percent = percentChange(a.n, b.n)
		cell.RunsA, cell.RunsB = 1, 1
		return cell
	}
	d := a.n - b.n
	if d < 0 {
		d = -d
	}
	diff := Count{n: d, has: true, src: a.src}
	cell.Kind = KindAbsoluteDifference
	cell.AbsDiff = &diff
	return cell
}

// percentChange is (b-a)/a as a percentage with one decimal, cut toward zero.
// a is not zero.
func percentChange(a, b int64) string {
	delta := new(big.Int).Sub(big.NewInt(b), big.NewInt(a))
	permille := new(big.Int).Mul(delta, big.NewInt(1000))
	permille.Quo(permille, big.NewInt(a)) // truncates toward zero
	sign := "+"
	if permille.Sign() < 0 {
		sign = "-"
		permille.Neg(permille)
	}
	whole, frac := new(big.Int).QuoRem(permille, big.NewInt(10), new(big.Int))
	return sign + whole.String() + "." + frac.String() + "%"
}

// ---- thresholds

// MinBaselineRuns is the number of baseline runs the protocol makes before the
// first compared run.
const MinBaselineRuns = 3

type metricDef struct {
	name  string
	bound Bound
	value func(r Row) (Count, bool)
}

var metricDefs = []metricDef{
	{MetricGoalsProven, BoundFloor, func(r Row) (Count, bool) { return r.Quality.GoalsProven, true }},
	{MetricJudgeGatePoints, BoundFloor, func(r Row) (Count, bool) { c, ok := r.Quality.JudgeGates["points"]; return c, ok }},
	{MetricDuplicateFindings, BoundCeiling, func(r Row) (Count, bool) { return r.Quality.DuplicateFindings, true }},
	{MetricFacts, BoundFloor, func(r Row) (Count, bool) { return r.Quality.Facts, true }},
	{MetricTurnsPerIntent, BoundCeiling, func(r Row) (Count, bool) {
		if r.TurnsPerIntent == nil {
			return Count{}, false
		}
		return r.TurnsPerIntent.P50, true
	}},
}

// metricValues reads one metric from every row. Each must be a counted number.
func metricValues(rows []Row, m metricDef) ([]int64, error) {
	out := make([]int64, 0, len(rows))
	for i, r := range rows {
		c, ok := m.value(r)
		if !ok || c.Source() != SourceCounted || !c.has {
			return nil, fmt.Errorf("llmreplay: row %d has no counted value for %s", i, m.name)
		}
		out = append(out, c.n)
	}
	return out, nil
}

// median2 is twice the median, so a median of two middle values stays exact.
func median2(v []int64) int64 {
	s := append([]int64(nil), v...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	if len(s)%2 == 1 {
		return 2 * s[len(s)/2]
	}
	return s[len(s)/2-1] + s[len(s)/2]
}

func spread(v []int64) int64 {
	lo, hi := v[0], v[0]
	for _, x := range v {
		lo, hi = min(lo, x), max(hi, x)
	}
	return hi - lo
}

func checkRunRows(rows []Row, variant string) error {
	for i, r := range rows {
		if r.Schema != ReportSchemaV1 || r.RunKind != "live" || r.Variant != variant || r.Lane != "*" {
			return fmt.Errorf("llmreplay: row %d is not a live %s run total", i, variant)
		}
		if d := stampDiffs(rows[0], r); len(d) > 0 {
			return fmt.Errorf("llmreplay: not comparable: row %d differs from row 0 in %s", i, strings.Join(d, ", "))
		}
	}
	return nil
}

func validRunID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// DeriveThresholds derives one absolute threshold per metric from the baseline
// L runs: goals proven and judge gate points floor at the median, duplicate
// findings ceiling at the median, facts floor at the factor times the median
// rounded down, turns per intent (the p50 of each run) ceiling at the factor
// times the median rounded up. Medians of an even number of runs are exact
// halves; floors round down and ceilings round up. It is the only place a factor
// is applied to a count.
func DeriveThresholds(base []BaselineRun, f ThresholdFactors) (Thresholds, error) {
	if len(base) < MinBaselineRuns {
		return Thresholds{}, fmt.Errorf("llmreplay: thresholds need at least %d baseline runs, got %d", MinBaselineRuns, len(base))
	}
	if f.FactsFloorTenths < 1 || f.FactsFloorTenths > 10 || f.TurnsCeilingTenths < 10 || f.TurnsCeilingTenths > 100 {
		return Thresholds{}, errors.New("llmreplay: threshold factors out of range")
	}
	ids := map[string]bool{}
	rows := make([]Row, 0, len(base))
	th := Thresholds{Metrics: map[string]Threshold{}}
	for _, b := range base {
		if !validRunID(b.ID) || ids[b.ID] {
			return Thresholds{}, errors.New("llmreplay: baseline run ids must be unique and use letters, digits, . _ -")
		}
		ids[b.ID] = true
		rows = append(rows, b.Row)
		th.BaselineRuns = append(th.BaselineRuns, b.ID)
	}
	if err := checkRunRows(rows, "L"); err != nil {
		return Thresholds{}, err
	}
	for _, m := range metricDefs {
		vals, err := metricValues(rows, m)
		if err != nil {
			return Thresholds{}, err
		}
		med2 := median2(vals)
		var v int64
		switch m.name {
		case MetricGoalsProven, MetricJudgeGatePoints:
			v = med2 / 2
		case MetricDuplicateFindings:
			v = (med2 + 1) / 2
		case MetricFacts:
			v = med2 * int64(f.FactsFloorTenths) / 20
		case MetricTurnsPerIntent:
			v = (med2*int64(f.TurnsCeilingTenths) + 19) / 20
		}
		th.Metrics[m.name] = Threshold{Bound: m.bound, Value: Counted(v)}
	}
	return th, nil
}

// CheckThresholds evaluates the K rows against the thresholds, one check per
// metric. A metric whose K median is on the good side of its threshold is met.
// Otherwise, when the K median differs from the L median by no more than the
// spread between the L runs, it is within variation; otherwise it is not met,
// a regression. A check carries no ratio.
func CheckThresholds(th Thresholds, baseline, k []Row) ([]ThresholdCheck, error) {
	if len(baseline) < MinBaselineRuns {
		return nil, fmt.Errorf("llmreplay: threshold checks need at least %d baseline rows", MinBaselineRuns)
	}
	if len(k) == 0 {
		return nil, errors.New("llmreplay: threshold checks need at least one K row")
	}
	if err := checkRunRows(baseline, "L"); err != nil {
		return nil, err
	}
	if err := checkRunRows(k, "K"); err != nil {
		return nil, err
	}
	if d := stampDiffs(baseline[0], k[0]); len(d) > 0 {
		return nil, fmt.Errorf("llmreplay: not comparable: the K rows differ from the baseline in %s", strings.Join(d, ", "))
	}
	var out []ThresholdCheck
	for _, m := range metricDefs {
		t, ok := th.Metrics[m.name]
		if !ok || t.Bound != m.bound || t.Value.Source() != SourceCounted || !t.Value.has {
			return nil, fmt.Errorf("llmreplay: the thresholds have no usable %s threshold", m.name)
		}
		lv, err := metricValues(baseline, m)
		if err != nil {
			return nil, err
		}
		kv, err := metricValues(k, m)
		if err != nil {
			return nil, err
		}
		kmed2, lmed2, thr2 := median2(kv), median2(lv), 2*t.Value.n
		met := kmed2 >= thr2
		if m.bound == BoundCeiling {
			met = kmed2 <= thr2
		}
		chk := ThresholdCheck{Metric: m.name, Bound: m.bound, Threshold: t.Value}
		for _, v := range kv {
			chk.Values = append(chk.Values, Counted(v))
		}
		dist := kmed2 - lmed2
		if dist < 0 {
			dist = -dist
		}
		switch {
		case met:
			chk.Outcome = OutcomeMet
		case dist <= 2*spread(lv):
			chk.Outcome = OutcomeWithinVariation
			chk.Detail = "below L"
			if m.bound == BoundCeiling {
				chk.Detail = "above L"
			}
		default:
			chk.Outcome = OutcomeNotMet
			chk.Detail = "regression in " + m.name
		}
		out = append(out, chk)
	}
	return out, nil
}

// ---- report file

// ReportEnv names the variable that switches report writing on.
const ReportEnv = "ARTEX_REPLAY_REPORT"

func checkReportPath(p string) error {
	if !filepath.IsAbs(p) {
		return errors.New("llmreplay: the report path must be absolute")
	}
	if filepath.Clean(p) != p {
		return errors.New("llmreplay: the report path must be clean (no .. and no repeated separators)")
	}
	for _, el := range strings.Split(p, string(filepath.Separator)) {
		if el == "benchmark-results" {
			return errors.New("llmreplay: reports must not go to benchmark-results")
		}
	}
	return nil
}

// ReportPathFromEnv returns the report path named by ARTEX_REPLAY_REPORT, or
// "" when it is not set. There is no default path.
func ReportPathFromEnv(getenv func(string) string) (string, error) {
	p := getenv(ReportEnv)
	if p == "" {
		return "", nil
	}
	if err := checkReportPath(p); err != nil {
		return "", err
	}
	return p, nil
}

// repoRootOf returns the directory of the nearest go.mod above dir, or "".
func repoRootOf(dir string) string {
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// WriteReport writes the documents as JSON lines to path. The path must be
// absolute and clean, must not lie in a benchmark-results directory and must
// not lie inside the repository of the working directory (a report left there
// could enter an image build context). The directory must exist. The checks
// look at the directory the file really lands in, after symlinks are resolved.
// The file is written under a temporary name in that directory and renamed over
// path, so a symlink at path is replaced, never written through.
func WriteReport(path string, docs ...any) error {
	if err := checkReportPath(path); err != nil {
		return err
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("llmreplay: report directory: %w", err)
	}
	target := filepath.Join(dir, filepath.Base(path))
	if err := checkReportPath(target); err != nil {
		return err
	}
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("llmreplay: working directory: %w", err)
	}
	if wd, err = filepath.EvalSymlinks(wd); err != nil {
		return fmt.Errorf("llmreplay: working directory: %w", err)
	}
	if root := repoRootOf(wd); root != "" {
		if rel, err := filepath.Rel(root, target); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("llmreplay: the report path is inside the repository")
		}
	}
	var buf bytes.Buffer
	for _, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			return fmt.Errorf("llmreplay: report document cannot be encoded: %w", err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	f, err := os.CreateTemp(dir, ".report-*.tmp") // mode 0600
	if err != nil {
		return fmt.Errorf("llmreplay: report file: %w", err)
	}
	tmp := f.Name()
	_, err = f.Write(buf.Bytes())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, target)
	}
	if err != nil {
		if rerr := os.Remove(tmp); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			err = errors.Join(err, rerr)
		}
		return fmt.Errorf("llmreplay: report file: %w", err)
	}
	return nil
}
