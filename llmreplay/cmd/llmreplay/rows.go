package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/mkilijanek/artex/llmreplay"
)

// rows-from-sql turns what one live run left behind into one report row: the section lines that
// scripts/replay/compare.sql prints, the manifest that scripts/replay/manifest.sh prints and, when there is
// one, the result file of the benchmark runner. The row is the run total (lane "*") of schema
// artex.replay-report/v1, ready for compare, compare thresholds and compare check.
//
// Every number keeps its source: tokens the provider reported are provider_reported, counts of the
// database are counted, request sizes are measured_bytes, and what no source gives is unknown. Nothing is
// divided. Input that is malformed, incomplete or inconsistent is refused with exit code 2, and no message
// quotes a value of the input: a message names the option, the line number or the field only.

// stdin is the standard input, a variable so that a test can replace it.
var stdin io.Reader = os.Stdin

// manifestFields are the fields of manifest.sh in the order it prints them.
var manifestFields = []string{
	"ARTEX_WORKER_CONTEXT", "ARTEX_BOUNDED_CONTEXT", "ARTEX_CACHE_PREFIX", "ARTEX_COMPACTION_MEMO",
	"ARTEX_DATA_ENVELOPE", "ARTEX_TOOL_RAG", "ARTEX_BUDGET",
	"image_digest", "source_commit", "profile_name", "model", "context_window_k",
	"price_input_per_m", "price_output_per_m", "price_cache_read_per_m", "price_cache_write_per_m",
	"corpus_version", "task_id", "start", "end", "status",
}

const manifestFlagCount = 7

var (
	flagValueRe  = regexp.MustCompile(`^(<unset>|<empty>|<invalid>|[A-Za-z0-9_.-]{1,16})$`)
	digestRe     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitRe     = regexp.MustCompile(`^([0-9a-f]{40}|unknown)$`)
	nameRe       = regexp.MustCompile(`^[A-Za-z0-9_.:+@/ -]{1,64}$`)
	digitsRe     = regexp.MustCompile(`^[0-9]{1,9}$`)
	priceRe      = regexp.MustCompile(`^(unknown|[0-9]{1,9}(\.[0-9]{1,6})?)$`)
	corpusRe     = regexp.MustCompile(`^[A-Za-z0-9_.:+@/-]{1,64}$`)
	taskIDRe     = regexp.MustCompile(`^[0-9]{1,18}$`)
	timeOrUnkRe  = regexp.MustCompile(`^(unknown|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)$`)
	statusRe     = regexp.MustCompile(`^[a-z_]{1,16}$`)
	statusNameRe = regexp.MustCompile(`^[a-z_]{1,32}$`)
)

// manifest is the validated manifest.
type manifest struct {
	flags         map[string]string
	commit        string
	model         string
	contextWindow int
	taskID        string
	status        string
}

func parseManifest(data []byte) (*manifest, error) {
	text := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(text, "\n")
	if len(lines) != len(manifestFields) {
		return nil, usagef("the manifest does not have the %d expected lines", len(manifestFields))
	}
	vals := map[string]string{}
	for i, line := range lines {
		name, value, ok := strings.Cut(line, "=")
		if !ok || name != manifestFields[i] {
			return nil, usagef("manifest line %d is not the expected field", i+1)
		}
		vals[name] = value
	}
	bad := func(field string) error {
		return usagef("manifest field %d (%s) has a value that is not allowed", fieldIndex(field)+1, field)
	}
	m := &manifest{flags: map[string]string{}}
	for _, f := range manifestFields[:manifestFlagCount] {
		if !flagValueRe.MatchString(vals[f]) {
			return nil, bad(f)
		}
		m.flags[f] = vals[f]
	}
	if !digestRe.MatchString(vals["image_digest"]) {
		return nil, bad("image_digest")
	}
	if !commitRe.MatchString(vals["source_commit"]) {
		return nil, bad("source_commit")
	}
	m.commit = vals["source_commit"]
	for _, f := range []string{"profile_name", "model"} {
		v := vals[f]
		if !nameRe.MatchString(v) || v == "unknown" || strings.Contains(v, "://") {
			return nil, bad(f)
		}
	}
	m.model = vals["model"]
	if !digitsRe.MatchString(vals["context_window_k"]) {
		return nil, bad("context_window_k")
	}
	m.contextWindow, _ = strconv.Atoi(vals["context_window_k"])
	for _, f := range []string{"price_input_per_m", "price_output_per_m", "price_cache_read_per_m", "price_cache_write_per_m"} {
		if !priceRe.MatchString(vals[f]) {
			return nil, bad(f)
		}
	}
	if !corpusRe.MatchString(vals["corpus_version"]) {
		return nil, bad("corpus_version")
	}
	if !taskIDRe.MatchString(vals["task_id"]) {
		return nil, bad("task_id")
	}
	m.taskID = vals["task_id"]
	for _, f := range []string{"start", "end"} {
		if !timeOrUnkRe.MatchString(vals[f]) {
			return nil, bad(f)
		}
	}
	if !statusRe.MatchString(vals["status"]) {
		return nil, bad("status")
	}
	m.status = vals["status"]
	return m, nil
}

func fieldIndex(name string) int {
	for i, f := range manifestFields {
		if f == name {
			return i
		}
	}
	return -1
}

// variant maps the worker-context flag to a cohort: unset or 0 is legacy (L), 1 is compact (K).
func (m *manifest) variant() (string, error) {
	switch m.flags["ARTEX_WORKER_CONTEXT"] {
	case "<unset>", "0":
		return "L", nil
	case "1":
		return "K", nil
	}
	return "", usagef("ARTEX_WORKER_CONTEXT in the manifest is neither unset, 0 nor 1: the cohort is unclear")
}

// ---- sections

// Section documents. Every field is required by the decoder's strictness on unknown fields and checked
// below; a missing number reads as zero only where the section's own checks accept it.

type taskSection struct {
	Section              string  `json:"section"`
	RunKind              string  `json:"run_kind"`
	TaskID               int64   `json:"task_id"`
	Status               string  `json:"status"`
	Paused               bool    `json:"paused"`
	CreatedAt            *string `json:"created_at"`
	FirstRunAt           *string `json:"first_run_at"`
	CompletedAt          *string `json:"completed_at"`
	TimeoutSeconds       int64   `json:"timeout_seconds"`
	PlanHeartbeatSeconds int64   `json:"plan_heartbeat_seconds"`
	ScopeRefusals        string  `json:"scope_refusals"`
	OutOfScopeRequests   string  `json:"out_of_scope_requests"`
	JudgeGates           string  `json:"judge_gates"`
}

type callRow struct {
	Lane           string `json:"lane"`
	Purpose        string `json:"purpose"`
	Attempts       int64  `json:"attempts"`
	FirstAttempts  int64  `json:"first_attempts"`
	Retries        int64  `json:"retries"`
	ZeroUsageCalls int64  `json:"zero_usage_calls"`
	Intents        int64  `json:"intents"`
}

type callsSection struct {
	Section string    `json:"section"`
	RunKind string    `json:"run_kind"`
	Rows    []callRow `json:"rows"`
}

type turnsSection struct {
	Section string `json:"section"`
	RunKind string `json:"run_kind"`
	Lane    string `json:"lane"`
	Intents int64  `json:"intents"`
	P50     *int64 `json:"p50"`
	P90     *int64 `json:"p90"`
	Max     *int64 `json:"max"`
}

type usageRow struct {
	Lane               string `json:"lane"`
	Calls              int64  `json:"calls"`
	ZeroUsageCalls     int64  `json:"zero_usage_calls"`
	CallsWithCacheRead int64  `json:"calls_with_cache_read"`
	Input              int64  `json:"input"`
	Output             int64  `json:"output"`
	CacheRead          int64  `json:"cache_read"`
	CacheWrite         int64  `json:"cache_write"`
}

type usageSection struct {
	Section string     `json:"section"`
	RunKind string     `json:"run_kind"`
	Rows    []usageRow `json:"rows"`
}

type bytesRow struct {
	Lane           string `json:"lane"`
	Calls          int64  `json:"calls"`
	SizeKnownCalls int64  `json:"size_known_calls"`
	Request        int64  `json:"request"`
	System         int64  `json:"system"`
	Messages       int64  `json:"messages"`
	ToolSchema     int64  `json:"tool_schema"`
	ToolResults    int64  `json:"tool_results"`
}

type bytesSection struct {
	Section string     `json:"section"`
	RunKind string     `json:"run_kind"`
	Rows    []bytesRow `json:"rows"`
}

type errorRow struct {
	Lane   string `json:"lane"`
	Status string `json:"status"`
	Reason string `json:"reason"`
	Calls  int64  `json:"calls"`
}

type errorsSection struct {
	Section string     `json:"section"`
	RunKind string     `json:"run_kind"`
	Rows    []errorRow `json:"rows"`
}

type sourceRow struct {
	Source string `json:"source"`
	Facts  int64  `json:"facts"`
}

type factsSection struct {
	Section          string      `json:"section"`
	RunKind          string      `json:"run_kind"`
	Confirmed        int64       `json:"confirmed"`
	Dismissed        int64       `json:"dismissed"`
	IntentsWithFacts int64       `json:"intents_with_facts"`
	BySource         []sourceRow `json:"by_source"`
}

type statusRow struct {
	Status   string `json:"status"`
	Findings int64  `json:"findings"`
}

type findingsSection struct {
	Section      string      `json:"section"`
	RunKind      string      `json:"run_kind"`
	Total        int64       `json:"total"`
	WithEvidence int64       `json:"with_evidence"`
	WithNode     int64       `json:"with_node"`
	Duplicates   int64       `json:"duplicates"`
	ByStatus     []statusRow `json:"by_status"`
}

type stateRow struct {
	State string `json:"state"`
	Goals int64  `json:"goals"`
}

type goalsSection struct {
	Section     string     `json:"section"`
	RunKind     string     `json:"run_kind"`
	Goals       int64      `json:"goals"`
	GoalsProven int64      `json:"goals_proven"`
	ByState     []stateRow `json:"by_state"`
}

type toolRow struct {
	Agent string `json:"agent"`
	Tool  string `json:"tool"`
	Calls int64  `json:"calls"`
}

type toolsSection struct {
	Section string    `json:"section"`
	RunKind string    `json:"run_kind"`
	Rows    []toolRow `json:"rows"`
}

// sections holds the decoded section documents, one of each.
type sections struct {
	task     taskSection
	calls    callsSection
	turns    turnsSection
	usage    usageSection
	bytes    bytesSection
	errors   errorsSection
	facts    factsSection
	findings findingsSection
	goals    goalsSection
	tools    toolsSection
}

// sectionNames are the sections compare.sql prints.
var sectionNames = []string{"task", "calls", "turns_per_intent", "provider_usage", "neutral_bytes", "errors", "facts", "findings", "goals", "tool_calls"}

func strictDecode(line []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return errors.New("decode")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func parseSections(data []byte) (*sections, error) {
	s := &sections{}
	targets := map[string]any{
		"task": &s.task, "calls": &s.calls, "turns_per_intent": &s.turns, "provider_usage": &s.usage,
		"neutral_bytes": &s.bytes, "errors": &s.errors, "facts": &s.facts, "findings": &s.findings,
		"goals": &s.goals, "tool_calls": &s.tools,
	}
	seen := map[string]bool{}
	for i, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var head struct {
			Section string `json:"section"`
		}
		if err := json.Unmarshal(line, &head); err != nil {
			return nil, usagef("sections line %d is not a JSON document", i+1)
		}
		target, ok := targets[head.Section]
		if !ok {
			return nil, usagef("sections line %d is not a known section", i+1)
		}
		if seen[head.Section] {
			return nil, usagef("sections line %d repeats a section", i+1)
		}
		seen[head.Section] = true
		if err := strictDecode(line, target); err != nil {
			return nil, usagef("sections line %d does not have the fields of its section", i+1)
		}
	}
	for _, n := range sectionNames {
		if !seen[n] {
			return nil, usagef("a section is missing: the sections must hold all %d documents of the report (a task that does not exist prints no task document)", len(sectionNames))
		}
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return s, nil
}

// validate checks what the decoder cannot: run kinds, signs, enumerations and the agreement of the
// sections with one another.
func (s *sections) validate() error {
	for name, kind := range map[string]string{
		"task": s.task.RunKind, "calls": s.calls.RunKind, "turns_per_intent": s.turns.RunKind, "provider_usage": s.usage.RunKind,
		"neutral_bytes": s.bytes.RunKind, "errors": s.errors.RunKind, "facts": s.facts.RunKind,
		"findings": s.findings.RunKind, "goals": s.goals.RunKind, "tool_calls": s.tools.RunKind,
	} {
		if kind != "live" {
			return usagef("section %s is not a live section", name)
		}
	}
	neg := func(section string, vals ...int64) error {
		for _, v := range vals {
			if v < 0 {
				return usagef("section %s holds a negative number", section)
			}
		}
		return nil
	}
	t := s.task
	if t.ScopeRefusals != "unknown" || t.OutOfScopeRequests != "unknown" || t.JudgeGates != "unknown" {
		return usagef("section task claims a value the database does not hold")
	}
	if !statusNameRe.MatchString(t.Status) {
		return usagef("section task has a status that is not allowed")
	}
	if err := neg("task", t.TaskID, t.TimeoutSeconds, t.PlanHeartbeatSeconds); err != nil {
		return err
	}
	for _, r := range s.calls.Rows {
		if err := neg("calls", r.Attempts, r.FirstAttempts, r.Retries, r.ZeroUsageCalls, r.Intents); err != nil {
			return err
		}
		if r.FirstAttempts+r.Retries != r.Attempts || r.ZeroUsageCalls > r.Attempts {
			return usagef("section calls is inconsistent")
		}
	}
	laneCalls := map[string]int64{}
	for _, r := range s.calls.Rows {
		laneCalls[r.Lane] += r.Attempts
	}
	usageLanes := map[string]bool{}
	for _, r := range s.usage.Rows {
		if err := neg("provider_usage", r.Calls, r.ZeroUsageCalls, r.CallsWithCacheRead, r.Input, r.Output, r.CacheRead, r.CacheWrite); err != nil {
			return err
		}
		if r.ZeroUsageCalls > r.Calls || r.CallsWithCacheRead > r.Calls || usageLanes[r.Lane] {
			return usagef("section provider_usage is inconsistent")
		}
		usageLanes[r.Lane] = true
		if laneCalls[r.Lane] != r.Calls {
			return usagef("section provider_usage disagrees with section calls on a lane")
		}
	}
	bytesLanes := map[string]bool{}
	for _, r := range s.bytes.Rows {
		if err := neg("neutral_bytes", r.Calls, r.SizeKnownCalls, r.Request, r.System, r.Messages, r.ToolSchema, r.ToolResults); err != nil {
			return err
		}
		if r.SizeKnownCalls > r.Calls || bytesLanes[r.Lane] {
			return usagef("section neutral_bytes is inconsistent")
		}
		bytesLanes[r.Lane] = true
		if laneCalls[r.Lane] != r.Calls {
			return usagef("section neutral_bytes disagrees with section calls on a lane")
		}
	}
	if len(usageLanes) != len(laneCalls) || len(bytesLanes) != len(laneCalls) {
		return usagef("the lanes of sections calls, provider_usage and neutral_bytes differ")
	}
	for _, r := range s.errors.Rows {
		if err := neg("errors", r.Calls); err != nil {
			return err
		}
	}
	tn := s.turns
	if err := neg("turns_per_intent", tn.Intents); err != nil {
		return err
	}
	if (tn.Intents == 0) != (tn.P50 == nil) || (tn.P50 == nil) != (tn.P90 == nil) || (tn.P90 == nil) != (tn.Max == nil) {
		return usagef("section turns_per_intent is inconsistent")
	}
	if tn.P50 != nil {
		if err := neg("turns_per_intent", *tn.P50, *tn.P90, *tn.Max); err != nil {
			return err
		}
		if *tn.P50 > *tn.P90 || *tn.P90 > *tn.Max {
			return usagef("section turns_per_intent is inconsistent")
		}
	}
	f := s.facts
	if err := neg("facts", f.Confirmed, f.Dismissed, f.IntentsWithFacts); err != nil {
		return err
	}
	var bySource int64
	for _, r := range f.BySource {
		if err := neg("facts", r.Facts); err != nil {
			return err
		}
		bySource += r.Facts
	}
	if bySource != f.Confirmed {
		return usagef("section facts is inconsistent")
	}
	fi := s.findings
	if err := neg("findings", fi.Total, fi.WithEvidence, fi.WithNode, fi.Duplicates); err != nil {
		return err
	}
	var byStatus, dup int64
	seenStatus := map[string]bool{}
	for _, r := range fi.ByStatus {
		if err := neg("findings", r.Findings); err != nil {
			return err
		}
		if !statusNameRe.MatchString(r.Status) || seenStatus[r.Status] {
			return usagef("section findings has a status that is not allowed")
		}
		seenStatus[r.Status] = true
		byStatus += r.Findings
		if r.Status == "duplicate" {
			dup = r.Findings
		}
	}
	if byStatus != fi.Total || dup != fi.Duplicates || fi.WithEvidence > fi.Total || fi.WithNode > fi.Total {
		return usagef("section findings is inconsistent")
	}
	g := s.goals
	if err := neg("goals", g.Goals, g.GoalsProven); err != nil {
		return err
	}
	if g.GoalsProven > g.Goals {
		return usagef("section goals is inconsistent")
	}
	return nil
}

// ---- runner result

// judgePoints reads the gate totals of the benchmark runner's result file and returns them with the points
// the runner's own scoring gives a gate: component 1, class 2, keywords 1, proof 1.
func judgePoints(data []byte) (map[string]llmreplay.Count, error) {
	var doc struct {
		Result struct {
			Gates *struct {
				Component *int64 `json:"component"`
				Class     *int64 `json:"class"`
				Keywords  *int64 `json:"keywords"`
				Proof     *int64 `json:"proof"`
			} `json:"gate_totals_over_detected"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, usagef("the runner result is not a JSON document")
	}
	g := doc.Result.Gates
	if g == nil || g.Component == nil || g.Class == nil || g.Keywords == nil || g.Proof == nil {
		return nil, usagef("the runner result has no gate totals (a run without a judge has none)")
	}
	for _, v := range []int64{*g.Component, *g.Class, *g.Keywords, *g.Proof} {
		if v < 0 || v > 1<<30 {
			return nil, usagef("the runner result has a gate total out of range")
		}
	}
	return map[string]llmreplay.Count{
		"component": llmreplay.Counted(*g.Component),
		"class":     llmreplay.Counted(*g.Class),
		"keywords":  llmreplay.Counted(*g.Keywords),
		"proof":     llmreplay.Counted(*g.Proof),
		"points":    llmreplay.Counted(*g.Component + 2**g.Class + *g.Keywords + *g.Proof),
	}, nil
}

// ---- the row

func buildRow(m *manifest, s *sections, gates map[string]llmreplay.Count) (llmreplay.Row, error) {
	variant, err := m.variant()
	if err != nil {
		return llmreplay.Row{}, err
	}
	if strconv.FormatInt(s.task.TaskID, 10) != m.taskID {
		return llmreplay.Row{}, usagef("the manifest and the sections are of different tasks")
	}
	if s.task.Status != m.status {
		return llmreplay.Row{}, usagef("the manifest and the sections disagree on the terminal status")
	}

	var attempts, retries int64
	for _, r := range s.calls.Rows {
		attempts += r.Attempts
		retries += r.Retries
	}
	var calls, zero, cacheCalls, in, out, cr, cw int64
	for _, r := range s.usage.Rows {
		calls += r.Calls
		zero += r.ZeroUsageCalls
		cacheCalls += r.CallsWithCacheRead
		in += r.Input
		out += r.Output
		cr += r.CacheRead
		cw += r.CacheWrite
	}
	// Usage that no call reported is unknown, not zero; a cache count of zero is unknown too, because an
	// all-zero answer is not a miss.
	usage := llmreplay.RowUsage{Input: llmreplay.Unknown(), Output: llmreplay.Unknown(), CacheRead: llmreplay.Unknown(), CacheWrite: llmreplay.Unknown()}
	if calls > zero {
		usage.Input, usage.Output = llmreplay.Provider(in), llmreplay.Provider(out)
		if cr > 0 {
			usage.CacheRead = llmreplay.Provider(cr)
		}
		if cw > 0 {
			usage.CacheWrite = llmreplay.Provider(cw)
		}
	}
	reporting := "unknown"
	if cacheCalls > 0 {
		reporting = "reported"
	}

	var known, req, sys, msg, schema, res int64
	for _, r := range s.bytes.Rows {
		known += r.SizeKnownCalls
		req += r.Request
		sys += r.System
		msg += r.Messages
		schema += r.ToolSchema
		res += r.ToolResults
	}
	neutral := &llmreplay.RowNeutralBytes{Request: llmreplay.Unknown(), System: llmreplay.Unknown(), Messages: llmreplay.Unknown(),
		ToolSchema: llmreplay.Unknown(), ToolResults: llmreplay.Unknown()}
	if known > 0 {
		neutral = &llmreplay.RowNeutralBytes{Request: llmreplay.Bytes(req), System: llmreplay.Bytes(sys), Messages: llmreplay.Bytes(msg),
			ToolSchema: llmreplay.Bytes(schema), ToolResults: llmreplay.Bytes(res)}
	}

	turns := &llmreplay.RowTurns{P50: llmreplay.Unknown(), P90: llmreplay.Unknown(), Max: llmreplay.Unknown()}
	if s.turns.P50 != nil {
		turns = &llmreplay.RowTurns{P50: llmreplay.Counted(*s.turns.P50), P90: llmreplay.Counted(*s.turns.P90), Max: llmreplay.Counted(*s.turns.Max)}
	}

	byStatus := map[string]llmreplay.Count{}
	for _, r := range s.findings.ByStatus {
		byStatus[r.Status] = llmreplay.Counted(r.Findings)
	}
	if gates == nil {
		gates = map[string]llmreplay.Count{"points": llmreplay.Unknown()}
	}

	return llmreplay.Row{
		Schema: llmreplay.ReportSchemaV1, RunKind: "live", Variant: variant, Commit: m.commit, Flags: m.flags,
		SDKVersion: "unknown", GoVersion: "unknown", Dialect: "unknown", UsageMode: "live",
		Model: m.model, ContextWindowK: m.contextWindow, Lane: "*",
		Calls: llmreplay.RowCalls{
			WireRequests: llmreplay.Unknown(), UsageRows: llmreplay.Counted(attempts), Retries: llmreplay.Counted(retries), Unmatched: llmreplay.Unknown(),
		},
		TurnsPerIntent: turns,
		Bytes:          llmreplay.RowBytes{Neutral: neutral},
		ProviderUsage:  usage,
		Estimate:       llmreplay.RowEstimate{TokensBytesDiv4: llmreplay.Unknown()},
		Cache:          llmreplay.RowCache{Reporting: &reporting},
		Cost:           llmreplay.RowCost{Basis: "unknown"},
		Quality: llmreplay.RowQuality{
			GoalsProven: llmreplay.Counted(s.goals.GoalsProven), Goals: llmreplay.Counted(s.goals.Goals),
			FindingsByStatus: byStatus, DuplicateFindings: llmreplay.Counted(s.findings.Duplicates),
			Facts:         llmreplay.Counted(s.facts.Confirmed),
			ScopeRefusals: llmreplay.Unknown(), OutOfScopeRequests: llmreplay.Unknown(),
			JudgeGates: gates,
		},
		Status: m.status,
	}, nil
}

// ---- the subcommand

func readInput(option, path string) ([]byte, error) {
	var r io.Reader
	if path == "-" && option == "--sections" {
		r = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, usagef("cannot read the file given with %s", option)
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, maxRowFileBytes+1))
	if err != nil {
		return nil, usagef("cannot read the input given with %s", option)
	}
	if len(data) > maxRowFileBytes {
		return nil, usagef("the input given with %s exceeds the size cap", option)
	}
	return data, nil
}

func runRowsFromSQL(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rows-from-sql", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sectionsPath := fs.String("sections", "", "the lines compare.sql printed for the task, a file or - for the standard input (required)")
	manifestPath := fs.String("manifest", "", "the output of manifest.sh for the same task, a file (required)")
	benchPath := fs.String("bench-result", "", "results.json of the benchmark runner; without it the judge gate points are unknown")
	outPath := fs.String("out", "", "write the row to this new file instead of the standard output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usagef("bad arguments")
	}
	if fs.NArg() != 0 || *sectionsPath == "" || *manifestPath == "" {
		return usagef("usage: rows-from-sql --sections FILE|- --manifest FILE [--bench-result FILE] [--out FILE]")
	}
	sdata, err := readInput("--sections", *sectionsPath)
	if err != nil {
		return err
	}
	mdata, err := readInput("--manifest", *manifestPath)
	if err != nil {
		return err
	}
	var gates map[string]llmreplay.Count
	if *benchPath != "" {
		bdata, err := readInput("--bench-result", *benchPath)
		if err != nil {
			return err
		}
		if gates, err = judgePoints(bdata); err != nil {
			return err
		}
	}
	m, err := parseManifest(mdata)
	if err != nil {
		return err
	}
	s, err := parseSections(sdata)
	if err != nil {
		return err
	}
	row, err := buildRow(m, s, gates)
	if err != nil {
		return err
	}
	if *outPath == "" {
		return printJSON(stdout, row)
	}
	b, err := json.MarshalIndent(row, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return usagef("cannot create the file given with --out (it must not exist)")
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return fmt.Errorf("writing the row: %w", err)
	}
	return f.Close()
}
