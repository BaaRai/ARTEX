package replaytest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmreplay"
)

// The variant table: the same recorded answers, the same graph and the same
// profile run under B (the commit with its defaults) and C1 to C4 and C-all (B
// plus one flag, then all four). Each variant has one positive assertion on a
// fixture and a dialect that exercise its flag, and the run fails when the
// measured change is zero, so a flag that silently stopped working is caught.
// A lane a flag does not concern must read the same as under B. Replay answers
// are fixed, so what differs between variants is only what the host sends.

type variant struct {
	name  string // the stamp of artex.replay-report/v1
	flags map[string]string
}

var variants = []variant{
	{"B", nil},
	{"C1", map[string]string{"ARTEX_WORKER_CONTEXT": "1"}},
	{"C2", map[string]string{"ARTEX_BOUNDED_CONTEXT": "1"}},
	{"C3", map[string]string{"ARTEX_CACHE_PREFIX": "1"}},
	{"C4", map[string]string{"ARTEX_COMPACTION_MEMO": "1"}},
	{"C-all", map[string]string{"ARTEX_WORKER_CONTEXT": "1", "ARTEX_BOUNDED_CONTEXT": "1", "ARTEX_CACHE_PREFIX": "1", "ARTEX_COMPACTION_MEMO": "1"}},
}

const (
	// compactLaunchCeiling is the budget of the compact worker launch
	// (agent/worker_launch_context_test.go).
	compactLaunchCeiling = 20 * 1024
	// traceResultBound is the bound of one trace slice (agent/trace_bounds.go).
	traceResultBound = 4096

	goalOne = "first planner goal of the variant table"
	goalTwo = "a second and different planner goal"
)

// scenario is a fixture, the adapter it runs on and the agent that runs it.
type scenario struct {
	id      string
	a       adapter
	planner bool
	doc     func(sd *seeds) string
}

// seeds are the graph ids the fixtures name.
type seeds struct {
	g           *graph
	traceIntent int64
	traceStep   int64
}

// seedVariantGraph gives the task a large graph (facts with long text and open
// intents) and an earlier intent whose trace holds one long step.
func seedVariantGraph(r *rig, g *graph) *seeds {
	r.t.Helper()
	for i := 0; i < 400; i++ {
		id, err := g.ts.AddNode(db.KindFact, map[string]any{
			"summary":    fmt.Sprintf("fact %d %s", i, strings.Repeat("s", 280)),
			"detail":     strings.Repeat("detail line\n", 150),
			"confidence": "observed",
		}, 0, "confirmed", "fixture", nil)
		if err != nil {
			r.t.Fatalf("seed a fact: %v", err)
		}
		if err := g.ts.Link(id, db.RelDerivedFrom, g.intent.ID); err != nil {
			r.t.Fatalf("link a fact: %v", err)
		}
	}
	for i := 0; i < 20; i++ {
		if _, err := g.ts.AddIntent(map[string]any{"summary": fmt.Sprintf("open intent %d %s", i, strings.Repeat("i", 150))}, 1, nil, "fixture"); err != nil {
			r.t.Fatalf("seed an intent: %v", err)
		}
	}
	ti, err := g.ts.AddIntent(map[string]any{"summary": "earlier intent with a long trace"}, 1, nil, "fixture")
	if err != nil {
		r.t.Fatalf("seed the trace intent: %v", err)
	}
	step, err := g.ts.AppendActivity(db.Activity{NodeID: &ti, Worker: "worker-1", Kind: "result", Tool: "Bash", Summary: "done", Detail: strings.Repeat("trace line xyz 0123456789\n", 800)})
	if err != nil {
		r.t.Fatalf("seed the trace: %v", err)
	}
	return &seeds{g: g, traceIntent: ti, traceStep: step}
}

func variantScenarios() []scenario {
	const usage0, usage1 = `{"input":1200,"output":40}`, `{"input":1500,"output":8}`
	worker := func(id, tool string, input func(*seeds) string) scenario {
		return scenario{id: id, a: ollamaStream, doc: func(sd *seeds) string {
			return fixtureDoc(id, jsonOf(ollamaStream.dialect), "scripted", []string{tool},
				laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn",
					toolStep(usage0, call(tool, input(sd))), textStep("done", usage1)))
		}}
	}
	return []scenario{
		worker("variant-large-graph", "node_detail", func(sd *seeds) string { return fmt.Sprintf(`{"id":%d}`, sd.g.intent.ID) }),
		worker("variant-long-trace", "get_worker_trace", func(sd *seeds) string {
			return fmt.Sprintf(`{"intent_id":%d,"step_ids":[%d]}`, sd.traceIntent, sd.traceStep)
		}),
		{id: "variant-planner-round", a: anthropicStream, planner: true, doc: func(*seeds) string {
			return fixtureDoc("variant-planner-round", jsonOf(anthropicStream.dialect), "scripted", []string{"node_detail"},
				laneDoc("planner", `{"session_role":"planner"}`, false, "fail", textStep("planned", usage0), textStep("planned again", usage1)))
		}},
	}
}

// observation is one fixture run under one variant.
type observation struct {
	sc     scenario
	v      variant
	doc    string
	flags  map[string]string
	reqs   []request
	usage  []usageRow
	counts llmreplay.Counts
	reason string
}

func (r *rig) sub(t *testing.T) *rig { return &rig{t: t, d: r.d, dir: r.dir} }

// observe runs the scenario under the variant, on the shared graph so that
// every variant sees the same ids and the same bytes of graph.
func observe(r *rig, sd *seeds, sc scenario, v variant) *observation {
	t := r.t
	t.Helper()
	before := len(r.usageRows(sd.g)) // rows of the runs before on this task
	setFlags(t, v.flags)
	doc := sc.doc(sd)
	w := startWire(t, doc, r.placeholders())
	cfg := providerConfig(sc.a, w, noRetry)
	o := &observation{sc: sc, v: v, doc: doc, flags: effectiveFlags()}
	if sc.planner {
		p := r.planner(cfg)
		for _, goal := range []string{goalOne, goalTwo} {
			_, reason, err := r.runPlanner(p, sd.g, goal)
			if err != nil {
				t.Fatalf("planner round: %v (%s)", err, reason)
			}
			o.reason = reason
		}
	} else {
		out := r.runWorker(r.worker(cfg), sd.g)
		if out.err != nil {
			t.Fatalf("worker run: %v", out.err)
		}
		o.reason = out.reason
	}
	o.reqs = w.requests(t)
	o.usage = r.usageRows(sd.g)[before:]
	o.counts = w.srv.Counts()
	return o
}

// ---- measures

type measure struct {
	n, total, maxReq                           int
	system, messages, schema, results, markers int
}

func measureOf(reqs []request) measure {
	var m measure
	for _, rq := range reqs {
		m.n++
		m.total += rq.BodyBytes
		m.maxReq = max(m.maxReq, rq.BodyBytes)
		m.system += rq.Sections.System
		m.messages += rq.Sections.Messages
		m.schema += rq.Sections.ToolSchema
		m.results += rq.Sections.ToolResults
		m.markers += len(rq.CacheMarkers)
	}
	return m
}

func (m measure) String() string {
	return fmt.Sprintf("requests %d, total %d, system %d, messages %d, tool schema %d, tool results %d, cache markers %d", m.n, m.total, m.system, m.messages, m.schema, m.results, m.markers)
}

func lane(reqs []request, name string) []request {
	var out []request
	for _, rq := range reqs {
		if rq.Lane == name {
			out = append(out, rq)
		}
	}
	return out
}

// ---- assertions; they take the part of testing.TB they need so that a test can
// run them against a flag that does nothing and see them fail

type reporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// positive fails when a measured change is not above zero.
func positive(t reporter, what string, delta int) {
	t.Helper()
	if delta <= 0 {
		t.Errorf("%s: the measured change is %d; it must be above zero, or the flag does nothing", what, delta)
	}
}

// identical fails unless both runs sent the same requests: the same bytes per
// request and the same structure once run-dependent values are normalised.
func identical(t reporter, what string, n normaliser, b, c *observation) {
	t.Helper()
	if len(b.reqs) != len(c.reqs) {
		t.Errorf("%s: %d requests under B and %d under %s", what, len(b.reqs), len(c.reqs), c.v.name)
		return
	}
	for i := range b.reqs {
		if b.reqs[i].BodyBytes != c.reqs[i].BodyBytes {
			t.Errorf("%s: request %d is %d bytes under B and %d under %s", what, i, b.reqs[i].BodyBytes, c.reqs[i].BodyBytes, c.v.name)
		} else if n.digest(b.reqs[i].Body) != n.digest(c.reqs[i].Body) {
			t.Errorf("%s: request %d has the same size under B and under %s and a different structure", what, i, c.v.name)
		}
	}
}

// toolProperties returns the parameter names of one tool in a request body.
func toolProperties(t reporter, dialect string, body []byte, tool string) []string {
	t.Helper()
	var in struct {
		Tools []struct {
			Name     string                                          `json:"name"`
			Schema   struct{ Properties map[string]json.RawMessage } `json:"input_schema"`
			Function struct {
				Name       string                                          `json:"name"`
				Parameters struct{ Properties map[string]json.RawMessage } `json:"parameters"`
			} `json:"function"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		t.Errorf("a request body is not JSON")
		return nil
	}
	for _, tl := range in.Tools {
		props, name := tl.Schema.Properties, tl.Name
		if dialect == "openai-chat" {
			props, name = tl.Function.Parameters.Properties, tl.Function.Name
		}
		if name != tool {
			continue
		}
		var out []string
		for k := range props {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	t.Errorf("tool %s is not in the request", tool)
	return nil
}

func hasAll(have []string, want ...string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// c1 is the worker launch: the message section of the first worker request
// falls, stays under the compact ceiling and the system section is the same
// (only with C1 alone: the other flags change the system prompt too).
func assertC1(t reporter, b, c *observation, systemSame bool) {
	t.Helper()
	bm, cm := b.reqs[0].Sections, c.reqs[0].Sections
	positive(t, "C1 message-section bytes of the first worker request (B minus "+c.v.name+")", bm.Messages-cm.Messages)
	if cm.Messages > compactLaunchCeiling {
		t.Errorf("C1: the first request's message section is %d bytes, above the compact ceiling of %d", cm.Messages, compactLaunchCeiling)
	}
	if systemSame && bm.System != cm.System {
		t.Errorf("C1: the system section changed from %d to %d bytes", bm.System, cm.System)
	}
}

// c2 is the trace: the trace tool gains its paging parameters in the tool
// schema, and the trace result block stays within the bound.
func assertC2(t reporter, b, c *observation) {
	t.Helper()
	paging := []string{"offset", "max_bytes", "before_step_id"}
	if hasAll(toolProperties(t, b.sc.a.dialect, b.reqs[0].Body, "get_worker_trace"), paging...) {
		t.Errorf("C2: the trace tool has its paging parameters under B")
	}
	if !hasAll(toolProperties(t, c.sc.a.dialect, c.reqs[0].Body, "get_worker_trace"), paging...) {
		t.Errorf("C2: the trace tool lacks its paging parameters under %s", c.v.name)
	}
	if len(b.reqs) < 2 || len(c.reqs) < 2 {
		t.Errorf("C2: the trace result never reached a second request")
		return
	}
	br, cr := b.reqs[1].Sections.ToolResults, c.reqs[1].Sections.ToolResults
	positive(t, "C2 trace result bytes (B minus "+c.v.name+")", br-cr)
	if cr == 0 || cr > traceResultBound {
		t.Errorf("C2: the trace result block is %d bytes, want 1 to %d", cr, traceResultBound)
	}
}

// markedPrefix is the request body up to the end of the first block that
// carries a cache marker.
func markedPrefix(t reporter, rq request) []byte {
	t.Helper()
	if len(rq.CacheMarkers) == 0 {
		t.Errorf("a request has no cache marker")
		return nil
	}
	return rq.Body[:rq.CacheMarkers[0].End]
}

// c3 is the planner round on the Messages dialect: one more cache marker, and
// the first marked prefix is the same for two different goals, without either.
func assertC3(t reporter, b, c *observation) {
	t.Helper()
	bm, cm := measureOf(b.reqs), measureOf(c.reqs)
	positive(t, "C3 cache markers added over two planner rounds ("+c.v.name+" minus B)", cm.markers-bm.markers)
	if len(c.reqs) != 2 {
		t.Errorf("C3: %d planner requests, want 2", len(c.reqs))
		return
	}
	for i, rq := range c.reqs {
		if len(rq.CacheMarkers) != len(b.reqs[i].CacheMarkers)+1 {
			t.Errorf("C3: round %d has %d cache markers under %s and %d under B, want one more", i, len(rq.CacheMarkers), c.v.name, len(b.reqs[i].CacheMarkers))
		}
	}
	p0, p1 := markedPrefix(t, c.reqs[0]), markedPrefix(t, c.reqs[1])
	if p0 != nil && !bytes.Equal(p0, p1) {
		t.Errorf("C3: the first marked prefix differs between the two goals (%d and %d bytes)", len(p0), len(p1))
	}
	for _, goal := range []string{goalOne, goalTwo} {
		if bytes.Contains(p0, []byte(goal)) {
			t.Errorf("C3: a goal is inside the cached prefix")
		}
	}
	sims := make([]llmreplay.SimRequest, len(c.reqs))
	for i, rq := range c.reqs {
		sims[i] = llmreplay.SimRequest{Session: rq.Session, Dialect: rq.Dialect, Body: rq.Body, Markers: rq.CacheMarkers}
	}
	reuse, err := llmreplay.SimulatePrefixReuse(sims)
	if err != nil {
		t.Errorf("C3: %v", err)
		return
	}
	positive(t, "C3 simulated prefix reuse of the second round, in bytes", reuse[1].ReusedBytes)
}

// ---- rows

// commitStampFits refuses a commit that reads "unknown" (or nothing) when a report is written:
// a row that cannot say which commit it measured is of no use to compare.
func commitStampFits(commit string, reportSet bool) error {
	if reportSet && (commit == "" || commit == "unknown") {
		return fmt.Errorf("the commit of the rows is %q: set ARTEX_REPLAY_COMMIT (the replay gate does it inside a git checkout)", commit)
	}
	return nil
}

func buildCommit() string {
	if c := os.Getenv("ARTEX_REPLAY_COMMIT"); c != "" {
		return c
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				return s.Value
			}
		}
	}
	return "unknown"
}

var reNormaRequire = regexp.MustCompile(`(?m)^[ \t]*(?:require[ \t]+)?github\.com/Autumn-27/norma[ \t]+(v[0-9][^ \t\r\n]*)`)

// normaVersionIn is the version of the SDK module that a go.mod requires; a
// replace line is not a requirement and is not read.
func normaVersionIn(gomod []byte) string {
	if m := reNormaRequire.FindSubmatch(gomod); m != nil {
		return string(m[1])
	}
	return "unknown"
}

// sdkVersion is the version of the SDK module the harness runs against. A test
// binary carries no build information about its dependencies, so the version is
// read from the go.mod above this file.
func sdkVersion() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "unknown"
	}
	for dir := filepath.Dir(file); ; {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
			return normaVersionIn(data)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "unknown"
		}
		dir = parent
	}
}

func ptr(s string) *string { return &s }

// rows returns one row per lane and one for the run.
func (o *observation) rows(t *testing.T) []llmreplay.Row {
	t.Helper()
	sum := sha256.Sum256([]byte(o.doc))
	names := map[string]bool{}
	for _, rq := range o.reqs {
		names[rq.Lane] = true
	}
	var lanes []string
	for n := range names {
		lanes = append(lanes, n)
	}
	sort.Strings(lanes)
	lanes = append(lanes, "*")
	var out []llmreplay.Row
	for _, ln := range lanes {
		reqs, usage := o.reqs, o.usage
		if ln != "*" {
			reqs = lane(o.reqs, ln)
			usage = nil
			for _, u := range o.usage {
				if laneRoles[ln] == u.Worker {
					usage = append(usage, u)
				}
			}
		}
		m := measureOf(reqs)
		var nr, ns, nm, nt, nx int
		for _, u := range usage {
			nr, ns, nm, nt, nx = nr+u.RequestBytes, ns+u.SystemBytes, nm+u.MessageBytes, nt+u.SchemaBytes, nx+u.ToolRBytes
		}
		neutral := llmreplay.RowNeutralBytes{Request: llmreplay.Bytes(int64(nr)), System: llmreplay.Bytes(int64(ns)), Messages: llmreplay.Bytes(int64(nm)),
			ToolSchema: llmreplay.Bytes(int64(nt)), ToolResults: llmreplay.Bytes(int64(nx))}
		exchanges := make([]llmreplay.Exchange, len(reqs))
		sims := make([]llmreplay.SimRequest, len(reqs))
		for i, rq := range reqs {
			exchanges[i] = rq.Exchange
			sims[i] = llmreplay.SimRequest{Session: rq.Session, Dialect: rq.Dialect, Body: rq.Body, Markers: rq.CacheMarkers}
		}
		provider, fixture, err := llmreplay.ObservedUsage(exchanges, false)
		if err != nil {
			t.Fatalf("usage cells of lane %s: %v", ln, err)
		}
		cache, err := llmreplay.SimulatedCache(sims)
		if err != nil {
			t.Fatalf("cache cells of lane %s: %v", ln, err)
		}
		row := llmreplay.Row{
			Schema: llmreplay.ReportSchemaV1, RunKind: "replay", Variant: o.v.name, Commit: buildCommit(), Flags: o.flags,
			SDKVersion: sdkVersion(), GoVersion: runtime.Version(),
			FixtureID: ptr(o.sc.id), FixtureSHA256: ptr(hex.EncodeToString(sum[:])), FixtureKind: ptr("synthetic"),
			Dialect: o.sc.a.dialect, Stream: o.sc.a.stream, UsageMode: reqs[0].UsageMode, Model: reqs[0].Model, ContextWindowK: contextWindowK,
			Lane: ln,
			Calls: llmreplay.RowCalls{
				WireRequests: llmreplay.Counted(int64(m.n)), UsageRows: llmreplay.Counted(int64(len(usage))),
				Retries: llmreplay.Counted(int64(max(0, m.n-len(usage)))), Unmatched: llmreplay.Counted(int64(o.counts.Unmatched)),
			},
			Bytes: llmreplay.RowBytes{
				Wire: &llmreplay.RowWireBytes{Total: llmreplay.Bytes(int64(m.total)), MaxRequest: llmreplay.Bytes(int64(m.maxReq)), System: llmreplay.Bytes(int64(m.system)),
					Messages: llmreplay.Bytes(int64(m.messages)), ToolSchema: llmreplay.Bytes(int64(m.schema)), ToolResults: llmreplay.Bytes(int64(m.results))},
				Neutral: &neutral,
			},
			ProviderUsage: provider, FixtureUsage: fixture,
			Estimate: llmreplay.RowEstimate{TokensBytesDiv4: llmreplay.EstimateFromBytes(m.total)},
			Cache:    cache,
			Cost:     llmreplay.RowCost{Basis: "unknown"},
			Status:   o.reason,
		}
		if ln == "worker-alpha" {
			perIntent := map[int64]int{}
			for _, u := range usage {
				if u.Attempt == 0 {
					perIntent[u.IntentID]++
				}
			}
			if len(perIntent) == 1 {
				for _, n := range perIntent {
					c := llmreplay.Counted(int64(n))
					row.TurnsPerIntent = &llmreplay.RowTurns{P50: c, P90: c, Max: c}
				}
			}
		}
		// A row must survive its own schema.
		raw, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("encode a row: %v", err)
		}
		if _, err := llmreplay.ParseRow(raw); err != nil {
			t.Fatalf("a row does not parse back: %v", err)
		}
		out = append(out, row)
	}
	return out
}

// field finds a cell of a comparison.
func field(res llmreplay.Result, name string) (llmreplay.Cell, bool) {
	for _, c := range res.Cells {
		if c.Field == name {
			return c, true
		}
	}
	return llmreplay.Cell{}, false
}

// nonZero says whether a cell is an absolute difference above zero.
func nonZero(c llmreplay.Cell) bool {
	return c.Kind == llmreplay.KindAbsoluteDifference && c.AbsDiff != nil && c.AbsDiff.HasNumber() && !c.AbsDiff.Equal(0)
}

// ---- the table

func TestVariantTable(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("variant table goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	n := normaliser{dirs: []string{r.dir}}
	byScenario := map[string]map[string]*observation{}
	rowsOf := map[string]map[string][]llmreplay.Row{}
	var all []llmreplay.Row
	for _, sc := range variantScenarios() {
		byScenario[sc.id], rowsOf[sc.id] = map[string]*observation{}, map[string][]llmreplay.Row{}
		for _, v := range variants {
			t.Run(sc.id+"/"+v.name, func(t *testing.T) {
				o := observe(r.sub(t), sd, sc, v)
				if o.counts.Unmatched != 0 || len(o.reqs) == 0 {
					t.Fatalf("unmatched %d, requests %d", o.counts.Unmatched, len(o.reqs))
				}
				for flag, want := range effectiveFlags() {
					if v.flags[flag] != want && !(want == "unset" && v.flags[flag] == "") {
						t.Fatalf("flag %s is %q under %s", flag, want, v.name)
					}
				}
				byScenario[sc.id][v.name] = o
				rows := o.rows(t)
				rowsOf[sc.id][v.name] = rows
				all = append(all, rows...)
				t.Logf("%s %-5s %s", sc.id, v.name, measureOf(o.reqs))
			})
		}
	}
	if t.Failed() {
		return
	}

	for _, sc := range variantScenarios() {
		b := byScenario[sc.id]["B"]
		get := func(v string) *observation { return byScenario[sc.id][v] }
		switch sc.id {
		case "variant-large-graph":
			assertC1(t, b, get("C1"), true)
			assertC1(t, b, get("C-all"), false)
			identical(t, sc.id+" under C3 (the flag concerns the Messages dialect only)", n, b, get("C3"))
		case "variant-long-trace":
			assertC2(t, b, get("C2"))
			assertC2(t, b, get("C-all"))
			identical(t, sc.id+" under C3 (the flag concerns the Messages dialect only)", n, b, get("C3"))
		case "variant-planner-round":
			assertC3(t, b, get("C3"))
			assertC3(t, b, get("C-all"))
			identical(t, sc.id+" under C1 (the flag concerns the worker launch only)", n, b, get("C1"))
		}
		// C4 has no task-level delta: its positive assertion is the in-package
		// memo test of package agent (TestScenarioCompactionMemoCountsWireRequests).
		identical(t, sc.id+" under C4", n, b, get("C4"))

		// The observed change of each variant against B, as the report states it:
		// absolute differences only, never a ratio.
		for _, v := range variants[1:] {
			res := llmreplay.Compare(rowsOf[sc.id]["B"][len(rowsOf[sc.id]["B"])-1], rowsOf[sc.id][v.name][len(rowsOf[sc.id][v.name])-1])
			if !res.Comparable {
				t.Errorf("%s: B and %s are not comparable: %s", sc.id, v.name, res.Reason)
				continue
			}
			for _, c := range res.Cells {
				if c.Kind == llmreplay.KindRelativeChange || c.Percent != "" {
					t.Errorf("%s %s: cell %s carries a relative change", sc.id, v.name, c.Field)
				}
			}
			bm, vm := measureOf(b.reqs), measureOf(get(v.name).reqs)
			b0, v0 := b.reqs[0].Sections, get(v.name).reqs[0].Sections
			t.Logf("delta %-22s %-5s vs B, whole run: total %+d, system %+d, messages %+d, tool schema %+d, tool results %+d, cache markers %+d; first request: system %+d, messages %+d, tool schema %+d",
				sc.id, v.name, vm.total-bm.total, vm.system-bm.system, vm.messages-bm.messages, vm.schema-bm.schema, vm.results-bm.results, vm.markers-bm.markers,
				v0.System-b0.System, v0.Messages-b0.Messages, v0.ToolSchema-b0.ToolSchema)
		}
	}
	// The cells that carry each positive assertion are non-zero in the report.
	for _, w := range []struct{ sc, v, field string }{
		{"variant-large-graph", "C1", "bytes.wire.messages"},
		{"variant-long-trace", "C2", "bytes.wire.tool_results"},
		{"variant-planner-round", "C3", "cache.markers"},
	} {
		rb, rv := rowsOf[w.sc]["B"], rowsOf[w.sc][w.v]
		res := llmreplay.Compare(rb[len(rb)-1], rv[len(rv)-1])
		if c, ok := field(res, w.field); !ok || !nonZero(c) {
			t.Errorf("%s under %s: cell %s is not a non-zero absolute difference: %+v", w.sc, w.v, w.field, c)
		}
	}
	// Every row carries the stamp of section 3: variant, the seven flags as they
	// were, the fixture, dialect, model, window and versions.
	for _, row := range all {
		if len(row.Flags) != len(flagNames) || row.SDKVersion == "" || row.GoVersion != runtime.Version() || row.Commit == "" ||
			row.FixtureID == nil || row.FixtureSHA256 == nil || row.FixtureKind == nil || row.Model != modelName ||
			row.ContextWindowK != contextWindowK || row.Dialect == "" {
			t.Errorf("a row of variant %s, lane %s has an incomplete stamp", row.Variant, row.Lane)
			continue
		}
		if err := commitStampFits(row.Commit, os.Getenv(llmreplay.ReportEnv) != ""); err != nil {
			t.Errorf("a row of variant %s, lane %s: %v", row.Variant, row.Lane, err)
		}
		if row.Variant == "B" {
			for flag, v := range row.Flags {
				if v != "unset" {
					t.Errorf("B row sets %s to %q", flag, v)
				}
			}
		}
	}
	if p, err := llmreplay.ReportPathFromEnv(os.Getenv); err != nil {
		t.Fatalf("report path: %v", err)
	} else if p != "" {
		docs := make([]any, len(all))
		for i := range all {
			docs[i] = all[i]
		}
		if err := llmreplay.WriteReport(p, docs...); err != nil {
			t.Fatalf("write the report: %v", err)
		}
	}
}

// recorder is a reporter that keeps what it is told, so a test can see an
// assertion report.
type recorder struct{ msgs []string }

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

// A flag that does nothing must fail its positive assertion: B run twice is
// what a variant looks like when its flag is ignored.
func TestPositiveAssertionsFailWhenAFlagDoesNothing(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("negative control goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	n := normaliser{dirs: []string{r.dir}}
	for _, sc := range variantScenarios() {
		t.Run(sc.id, func(t *testing.T) {
			x, y := observe(r.sub(t), sd, sc, variants[0]), observe(r.sub(t), sd, sc, variants[0])
			y.v = variant{name: "ignored flag"}
			var rec recorder
			switch sc.id {
			case "variant-large-graph":
				assertC1(&rec, x, y, true)
			case "variant-long-trace":
				assertC2(&rec, x, y)
			case "variant-planner-round":
				assertC3(&rec, x, y)
			}
			if len(rec.msgs) == 0 {
				t.Error("the positive assertion passed although the flag changed nothing")
			}
			var same recorder
			identical(&same, sc.id, n, x, y)
			if len(same.msgs) != 0 {
				t.Errorf("two runs under B differ: %v", same.msgs)
			}
		})
	}
	// And the helper itself: a zero or negative change fails, a positive one passes.
	var rec recorder
	positive(&rec, "zero", 0)
	positive(&rec, "negative", -3)
	positive(&rec, "positive", 1)
	if len(rec.msgs) != 2 {
		t.Errorf("positive reported %d failures for a zero, a negative and a positive change, want 2", len(rec.msgs))
	}
}

// A row states the SDK version it was measured against, and the comparison refuses
// rows of two versions; a version that reads "unknown" would let two different SDKs
// pass for the same one. The version is the one go.mod requires.
func TestSDKVersionIsTheOneGoModRequires(t *testing.T) {
	if v := sdkVersion(); !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+`).MatchString(v) {
		t.Errorf("sdkVersion() = %q, want the version go.mod requires", v)
	}
	for name, tc := range map[string]struct{ gomod, want string }{
		"a require block":        {"module m\n\nrequire (\n\tgithub.com/Autumn-27/norma v0.7.4\n\tother.example/x v1.0.0\n)\n", "v0.7.4"},
		"a single require":       {"module m\n\nrequire github.com/Autumn-27/norma v0.4.8\n", "v0.4.8"},
		"a replace is not read":  {"module m\n\nrequire github.com/Autumn-27/norma v0.7.4\nreplace github.com/Autumn-27/norma => /norma\n", "v0.7.4"},
		"a replace with version": {"module m\n\nrequire github.com/Autumn-27/norma v0.7.4\nreplace github.com/Autumn-27/norma v0.7.4 => ./third_party/norma v0.0.0\n", "v0.7.4"},
		"no SDK":                 {"module m\n\nrequire other.example/x v1.0.0\n", "unknown"},
	} {
		if got := normaVersionIn([]byte(tc.gomod)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// A second run on the same graph must report the rows of that run only: the
// usage rows, and the retry and token figures derived from them, may not add
// up the runs before.
func TestObserveReportsOnlyTheRowsOfItsRun(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("usage slice goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	sc := variantScenarios()[0]
	for i := 0; i < 3; i++ {
		o := observe(r.sub(t), sd, sc, variants[0])
		if len(o.usage) != len(o.reqs) {
			t.Fatalf("run %d: %d usage rows for %d requests on the wire", i+1, len(o.usage), len(o.reqs))
		}
	}
}
