package replaytest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Size regression assertions. Ceilings are upper bounds written down with the
// reason for each, never exact digests: a different SDK or a reworded prompt moves
// both sides of a relation together, and a raised ceiling is a reviewed change made
// in the same commit as its cause. Relations between variants are asserted inside
// one run, so they hold on any SDK.

// byteCeiling is the most bytes a lane of one fixture may send: the
// largest single request and the whole run, measured on the wire.
type byteCeiling struct {
	scenario, lane    string
	maxRequest, total int
	why               string
}

// contextByteCeilings hold for every variant of the table. Each is the measured
// largest figure of any variant plus headroom of about eight percent (ids and
// session names move a few bytes from run to run); the flags that add text, C2 and
// C3, are inside it.
var contextByteCeilings = []byteCeiling{
	{scenario: "variant-large-graph", lane: "worker-alpha", maxRequest: 56000, total: 112000,
		why: "one worker run on 400 facts and 21 open intents: the legacy launch message is the bulk"},
	{scenario: "variant-long-trace", lane: "worker-alpha", maxRequest: 80500, total: 136000,
		why: "the same graph and one 20 KiB trace result, which only the bounded context cuts"},
	{scenario: "variant-planner-round", lane: "planner", maxRequest: 67000, total: 134000,
		why: "two planner rounds on the Messages dialect: system, snapshot and the planner's tool schemas"},
}

// ceilingFor finds the ceiling of a lane of a fixture; a lane with none fails the
// test, so a new lane cannot go unmeasured.
func ceilingFor(scenario, lane string) (byteCeiling, bool) {
	for _, c := range contextByteCeilings {
		if c.scenario == scenario && c.lane == lane {
			return c, true
		}
	}
	return byteCeiling{}, false
}

// laneNames lists the lanes an observation's requests went to, in order of
// first appearance.
func laneNames(o *observation) []string {
	var out []string
	seen := map[string]bool{}
	for _, rq := range o.reqs {
		if !seen[rq.Lane] {
			seen[rq.Lane] = true
			out = append(out, rq.Lane)
		}
	}
	return out
}

// checkByteCeilings fails, naming lane, variant and both numbers, for every lane of
// the observation whose largest request or whole run is above its ceiling.
func checkByteCeilings(t reporter, o *observation) {
	t.Helper()
	for _, ln := range laneNames(o) {
		c, ok := ceilingFor(o.sc.id, ln)
		if !ok {
			t.Errorf("%s: lane %s has no byte ceiling: add one with its reason", o.sc.id, ln)
			continue
		}
		m := measureOf(lane(o.reqs, ln))
		if m.maxReq > c.maxRequest {
			t.Errorf("%s under %s: lane %s sent a request of %d bytes, above its ceiling of %d (%s)", o.sc.id, o.v.name, ln, m.maxReq, c.maxRequest, c.why)
		}
		if m.total > c.total {
			t.Errorf("%s under %s: lane %s sent %d bytes in %d requests, above its ceiling of %d (%s)", o.sc.id, o.v.name, ln, m.total, m.n, c.total, c.why)
		}
	}
}

// observeTable runs every scenario of the variant table under every variant, on one
// graph, and returns the observations by scenario and variant name.
func observeTable(t *testing.T) (map[string]map[string]*observation, normaliser) {
	t.Helper()
	r := newRig(t)
	g := r.newGraph("size goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	out := map[string]map[string]*observation{}
	for _, sc := range variantScenarios() {
		out[sc.id] = map[string]*observation{}
		for _, v := range variants {
			t.Run(sc.id+"/"+v.name, func(t *testing.T) {
				o := observe(r.sub(t), sd, sc, v)
				if o.counts.Unmatched != 0 || len(o.reqs) == 0 {
					t.Fatalf("unmatched %d, requests %d", o.counts.Unmatched, len(o.reqs))
				}
				out[sc.id][v.name] = o
				for _, ln := range laneNames(o) {
					m := measureOf(lane(o.reqs, ln))
					t.Logf("%s %-5s lane %s: %s, largest request %d", sc.id, v.name, ln, m, m.maxReq)
				}
			})
		}
	}
	return out, normaliser{dirs: []string{r.dir}}
}

func TestContextBytesStayUnderTheirCeilings(t *testing.T) {
	table, _ := observeTable(t)
	if t.Failed() {
		return
	}
	for _, sc := range variantScenarios() {
		for _, v := range variants {
			checkByteCeilings(t, table[sc.id][v.name])
		}
	}
}

// addedTextAllowance is what a flag may add to the system and tool-schema sections
// over a whole run: C2's paging guidance and parameters (about 2.6 KB over two
// requests) and C3's marker text, with headroom.
const addedTextAllowance = 3072

// checkRelations states what a flag may do to a run, against the same fixture under
// B: no flag grows the message or tool-result sections, and none adds more than
// addedTextAllowance bytes of system and tool-schema text. A flag that bloats the
// context instead of trimming it fails here.
func checkRelations(t reporter, b, c *observation) {
	t.Helper()
	bm, cm := measureOf(b.reqs), measureOf(c.reqs)
	if cm.n != bm.n {
		t.Errorf("%s under %s: %d requests, %d under B", c.sc.id, c.v.name, cm.n, bm.n)
		return
	}
	if cm.messages > bm.messages {
		t.Errorf("%s under %s: the message sections total %d bytes, %d under B: a flag must not grow them", c.sc.id, c.v.name, cm.messages, bm.messages)
	}
	if cm.results > bm.results {
		t.Errorf("%s under %s: the tool results total %d bytes, %d under B: a flag must not grow them", c.sc.id, c.v.name, cm.results, bm.results)
	}
	if added := cm.system + cm.schema - bm.system - bm.schema; added > addedTextAllowance {
		t.Errorf("%s under %s: %d bytes of system and tool-schema text added over B, allowance %d", c.sc.id, c.v.name, added, addedTextAllowance)
	}
}

func TestVariantsKeepToTheirRelationsToB(t *testing.T) {
	table, _ := observeTable(t)
	if t.Failed() {
		return
	}
	for _, sc := range variantScenarios() {
		for _, v := range variants[1:] {
			checkRelations(t, table[sc.id]["B"], table[sc.id][v.name])
		}
	}
}

// A flag that makes a run bigger fails the relations: B with a bloated launch stands
// in for it.
func TestRelationsFailForAVariantThatGrowsTheContext(t *testing.T) {
	table, _ := observeTable(t)
	b := table["variant-large-graph"]["B"]
	grown := *table["variant-large-graph"]["C1"]
	grown.reqs = append([]request(nil), grown.reqs...)
	grown.reqs[0].Sections.Messages = b.reqs[0].Sections.Messages * 2
	grown.reqs[0].Sections.System += 5000
	var rec recorder
	checkRelations(&rec, b, &grown)
	if len(rec.msgs) != 2 {
		t.Fatalf("a variant with doubled messages and 5000 added system bytes gave %d findings, want 2: %v", len(rec.msgs), rec.msgs)
	}
}

// enlargeGraph adds what a bigger engagement would hold on top of the variant
// graph: more open intents with long summaries and more facts.
func enlargeGraph(r *rig, g *graph) {
	r.t.Helper()
	for i := 0; i < 120; i++ {
		if _, err := g.ts.AddIntent(map[string]any{"summary": fmt.Sprintf("extra open intent %d %s", i, strings.Repeat("e", 600))}, 1, nil, "fixture"); err != nil {
			r.t.Fatalf("seed an extra intent: %v", err)
		}
	}
}

// A deliberately enlarged graph makes the context-byte check fail, and the message
// names the lane and both numbers.
func TestEnlargedGraphFailsTheContextByteCheck(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("size goal", markerAlpha+" assigned intent")
	sd := seedVariantGraph(r, g)
	enlargeGraph(r, g)
	var sc scenario
	for _, s := range variantScenarios() {
		if s.id == "variant-large-graph" {
			sc = s
		}
	}
	o := observe(r.sub(t), sd, sc, variants[0])
	var rec recorder
	checkByteCeilings(&rec, o)
	m := measureOf(o.reqs)
	c, _ := ceilingFor(sc.id, "worker-alpha")
	if len(rec.msgs) == 0 {
		t.Fatalf("the enlarged graph sent %d bytes (largest request %d) and stayed under the ceilings %d and %d", m.total, m.maxReq, c.total, c.maxRequest)
	}
	for _, msg := range rec.msgs {
		if !strings.Contains(msg, "worker-alpha") {
			t.Errorf("the message does not name the lane: %s", msg)
		}
	}
	joined := strings.Join(rec.msgs, "\n")
	for _, want := range []string{fmt.Sprint(m.maxReq), fmt.Sprint(c.maxRequest)} {
		if !strings.Contains(joined, want) {
			t.Errorf("the findings do not state %s: %s", want, joined)
		}
	}
}

// ---- prompt sizes on the wire

// The system section per role is measured on the wire in both dialects, on the
// smallest graph a run can have, so that what is measured is the prompt and not the
// graph. The ceilings are the reviewed provider-facing ones of the agent package
// (agent/cache_prefix_test.go) plus a little for the wire's own framing: the JSON
// escaping of the prompt and the role keys of a message.
const wireFramingAllowance = 1024

var reviewedSystemCeilings = map[string]int{"worker": 14000, "planner": 16000}

// checkSystemCeiling fails, naming role, dialect and both numbers, when the system
// section is above the reviewed ceiling plus the framing allowance.
func checkSystemCeiling(t reporter, role, dialect string, got, reviewed int) {
	t.Helper()
	if got > reviewed+wireFramingAllowance {
		t.Errorf("%s system section on the %s wire is %d bytes, above the reviewed ceiling of %d plus %d of framing", role, dialect, got, reviewed, wireFramingAllowance)
	}
}

func TestWireSystemBytesPerRoleStayUnderTheReviewedCeilings(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("prompt size goal", markerAlpha+" probe")
			doc := fixtureDoc("prompt-sizes", jsonOf(a.dialect), "scripted", []string{"node_detail"},
				laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn", textStep("done", "")),
				laneDoc("planner", `{"session_role":"planner"}`, false, "end_turn", textStep("planned", "")))
			w := startWire(t, doc, r.placeholders())
			cfg := providerConfig(a, w, noRetry)
			if out := r.runWorker(r.worker(cfg), g); out.err != nil {
				t.Fatalf("worker: %v", out.err)
			}
			if _, reason, err := r.runPlanner(r.planner(cfg), g, "prompt size goal"); err != nil {
				t.Fatalf("planner: %v (%s)", err, reason)
			}
			seen := map[string]int{}
			for _, rq := range w.requests(t) {
				role := laneRoles[rq.Lane]
				seen[role] = rq.Sections.System
				if rq.Sections.System == 0 {
					t.Errorf("%s: no system section on the wire", role)
				}
				checkSystemCeiling(t, role, a.dialect, rq.Sections.System, reviewedSystemCeilings[role])
				t.Logf("%s system section on the %s wire: %d bytes (reviewed ceiling %d)", role, a.dialect, rq.Sections.System, reviewedSystemCeilings[role])
			}
			if len(seen) != len(reviewedSystemCeilings) {
				t.Errorf("roles measured: %v, want %d", seen, len(reviewedSystemCeilings))
			}
		})
	}
}

// A ceiling one byte under the measured figure, framing included, fails the check.
func TestSystemCeilingCheckFailsAboveTheCeiling(t *testing.T) {
	var rec recorder
	checkSystemCeiling(&rec, "worker", "openai-chat", 15025, 14000)
	checkSystemCeiling(&rec, "worker", "openai-chat", 15024, 14000)
	if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], "15025") || !strings.Contains(rec.msgs[0], "14000") || !strings.Contains(rec.msgs[0], "worker") {
		t.Fatalf("findings: %v", rec.msgs)
	}
}

// ---- tool results on the wire

// toolResultTexts returns the text of every tool-result block of a request body, in
// order, decoded: the length of a text is its characters as the SDK capped them,
// not the bytes of its JSON escaping.
func toolResultTexts(t reporter, dialect string, body []byte) []string {
	t.Helper()
	var in struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		t.Errorf("a request body is not JSON")
		return nil
	}
	// textOf reads a content value that is a string or a list of text blocks.
	textOf := func(raw json.RawMessage) string {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		var blocks []struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(raw, &blocks); err != nil {
			t.Errorf("a tool result is neither a string nor a list of blocks")
			return ""
		}
		var b strings.Builder
		for _, x := range blocks {
			b.WriteString(x.Text)
		}
		return b.String()
	}
	var out []string
	for _, m := range in.Messages {
		switch dialect {
		case "openai-chat":
			if m.Role == "tool" {
				out = append(out, textOf(m.Content))
			}
		case "anthropic-messages":
			var blocks []struct {
				Type    string          `json:"type"`
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(m.Content, &blocks) != nil {
				continue
			}
			for _, b := range blocks {
				if b.Type == "tool_result" {
					out = append(out, textOf(b.Content))
				}
			}
		}
	}
	return out
}

// toolResultCap is the cap the SDK puts on one tool result (characters); the host
// configures none of its own for the tools of the run.
const toolResultCap = 30000

// spillCapSlack is what a Bash result that was saved to a file may exceed the cap by. Norma
// v0.10.1 puts the omission note and the saved copy's size, line count, path and SHA-256 inside
// the framed result, but reserves room for the notice of the older format (boundaryReserve and
// spillNoticeOverhead in harness/untrusted.go); the result measured 30001 characters. The bound
// stays small, and megabytes must still never reach the request (largeBashRequestCeiling).
// Reported to the fork as Norma#81; drop the slack when that is fixed.
const spillCapSlack = 64

// checkToolResultBounds fails, naming the request and both numbers, for every
// tool-result block above the cap, and, with bounded true, for every block above
// the bound of one trace slice.
func checkToolResultBounds(t reporter, o *observation, bounded bool) {
	t.Helper()
	checkToolResultBoundsSlack(t, o, bounded, 0)
}

// checkToolResultBoundsSlack is checkToolResultBounds with the cap raised by slack characters.
func checkToolResultBoundsSlack(t reporter, o *observation, bounded bool, slack int) {
	t.Helper()
	for i, rq := range o.reqs {
		for j, text := range toolResultTexts(t, rq.Dialect, rq.Body) {
			if len(text) > toolResultCap+slack {
				t.Errorf("%s under %s: request %d, tool result %d is %d characters, above the cap of %d", o.sc.id, o.v.name, i, j, len(text), toolResultCap+slack)
			}
			if bounded && len(text) > traceResultBound {
				t.Errorf("%s under %s: request %d, tool result %d is %d characters, above the trace bound of %d", o.sc.id, o.v.name, i, j, len(text), traceResultBound)
			}
		}
	}
}

func TestTraceResultsAreBoundedInEveryRequest(t *testing.T) {
	table, _ := observeTable(t)
	if t.Failed() {
		return
	}
	for _, sc := range variantScenarios() {
		for _, v := range variants {
			o := table[sc.id][v.name]
			bounded := sc.id == "variant-long-trace" && (v.name == "C2" || v.name == "C-all")
			checkToolResultBounds(t, o, bounded)
		}
	}
	// The check measures something: under B the trace result is above the bound.
	var rec recorder
	checkToolResultBounds(&rec, table["variant-long-trace"]["B"], true)
	if len(rec.msgs) == 0 {
		t.Error("the trace result under B is within the bound, so the bound check proves nothing")
	}
	for _, msg := range rec.msgs {
		if !strings.Contains(msg, fmt.Sprint(traceResultBound)) {
			t.Errorf("the finding does not state the bound: %s", msg)
		}
	}
}

// ---- calls

func TestCallCountsAreExactPerScenario(t *testing.T) {
	table, _ := observeTable(t)
	if t.Failed() {
		return
	}
	// Each scripted run is two answers on one lane and no fault: two wire requests, two
	// ledger rows and no retry, under every variant.
	want := map[string]struct {
		lane string
		n    int64
	}{
		"variant-large-graph":   {"worker-alpha", 2},
		"variant-long-trace":    {"worker-alpha", 2},
		"variant-planner-round": {"planner", 2},
	}
	for _, sc := range variantScenarios() {
		for _, v := range variants {
			o := table[sc.id][v.name]
			for _, row := range o.rows(t) {
				w := want[sc.id]
				n := w.n
				if row.Lane != w.lane && row.Lane != "*" {
					t.Errorf("%s under %s: a row for lane %q", sc.id, v.name, row.Lane)
					continue
				}
				if !row.Calls.WireRequests.Equal(n) || !row.Calls.UsageRows.Equal(n) || !row.Calls.Retries.Equal(0) || !row.Calls.Unmatched.Equal(0) {
					t.Errorf("%s under %s, lane %s: wire %v, usage rows %v, retries %v, unmatched %v; want %d, %d, 0, 0",
						sc.id, v.name, row.Lane, row.Calls.WireRequests, row.Calls.UsageRows, row.Calls.Retries, row.Calls.Unmatched, n, n)
				}
			}
		}
	}
}

// Two transient answers before the real one: the SDK asks three times, the ledger
// records the one call that came out of it, so the report says two retries.
func TestRetriesAreCountedExactlyInTheReport(t *testing.T) {
	for _, a := range allAdapters {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("retry count goal", markerAlpha+" probe")
			doc := fixtureDoc("retry-count", jsonOf(a.dialect), "scripted", []string{"node_detail"},
				laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail",
					faultStep(status(503, "transient")), faultStep(status(503, "transient")), textStep("recovered", `{"input":12,"output":3}`)))
			sc := scenario{id: "retry-count", a: a}
			w := startWire(t, doc, r.placeholders())
			if out := r.runWorker(r.worker(providerConfig(a, w, fastRetry)), g); out.err != nil || out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", out.reason, out.err)
			}
			o := &observation{sc: sc, v: variants[0], doc: doc, flags: effectiveFlags(), reqs: w.requests(t), usage: r.usageRows(g), counts: w.srv.Counts(), reason: "completed"}
			for _, row := range o.rows(t) {
				if !row.Calls.WireRequests.Equal(3) || !row.Calls.UsageRows.Equal(1) || !row.Calls.Retries.Equal(2) {
					t.Errorf("lane %s: wire %v, usage rows %v, retries %v; want 3, 1, 2", row.Lane, row.Calls.WireRequests, row.Calls.UsageRows, row.Calls.Retries)
				}
			}
		})
	}
}

// ---- tracked fixtures

// trackedFixture reads a fixture file the repository tracks; the scenarios run the
// file itself, so what the safety walk checks is what the tests serve.
func trackedFixture(t *testing.T, name string) string {
	t.Helper()
	// A rig changes the working directory, so the path is taken from this file's own.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("the place of the test sources is unknown")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "llmreplay", "testdata", "fixtures", name+".json"))
	if err != nil {
		t.Fatalf("tracked fixture %s: %v", name, err)
	}
	return string(b)
}

// ---- the text of a request

// part is one piece of text of a request body, decoded: the system text, the text of
// a user or assistant message, the arguments of a tool call, the text of a tool result.
type part struct {
	section string // "system", "user", "assistant", "tool_use" or "tool"
	msg     int    // index of the message; -1 for the system field of the Messages dialect
	text    string
}

// blockText reads a content value that is a string or a list of blocks, and returns
// the text of the blocks: text blocks, and the nested content of tool results.
func blockText(raw json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, true
	}
	var blocks []struct {
		Type    string          `json:"type"`
		Text    string          `json:"text"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return "", false
	}
	var b strings.Builder
	for _, x := range blocks {
		b.WriteString(x.Text)
		if len(x.Content) > 0 {
			inner, ok := blockText(x.Content)
			if !ok {
				return "", false
			}
			b.WriteString(inner)
		}
	}
	return b.String(), true
}

// textParts splits a request body into its texts, in order. The tool schemas are not
// text of the conversation and are not part of it.
func textParts(t reporter, dialect string, body []byte) []part {
	t.Helper()
	var in struct {
		System   json.RawMessage `json:"system"`
		Messages []struct {
			Role      string          `json:"role"`
			Content   json.RawMessage `json:"content"`
			ToolCalls []struct {
				Function struct {
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		t.Errorf("a request body is not JSON")
		return nil
	}
	var out []part
	if len(in.System) > 0 {
		text, ok := blockText(in.System)
		if !ok {
			t.Errorf("the system field is neither a string nor a list of blocks")
		}
		out = append(out, part{"system", -1, text})
	}
	for i, m := range in.Messages {
		for _, tc := range m.ToolCalls {
			out = append(out, part{"tool_use", i, tc.Function.Arguments})
		}
		if len(m.Content) == 0 || string(m.Content) == "null" {
			continue
		}
		section := m.Role
		if dialect == "openai-chat" && m.Role == "tool" {
			section = "tool"
		}
		var blocks []struct {
			Type    string          `json:"type"`
			Text    string          `json:"text"`
			Input   json.RawMessage `json:"input"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(m.Content, &blocks) != nil {
			text, ok := blockText(m.Content)
			if !ok {
				t.Errorf("message %d: its content is neither a string nor a list of blocks", i)
			}
			out = append(out, part{section, i, text})
			continue
		}
		for _, b := range blocks {
			switch b.Type {
			case "tool_use":
				out = append(out, part{"tool_use", i, string(b.Input)})
			case "tool_result":
				text, ok := blockText(b.Content)
				if !ok {
					t.Errorf("message %d: a tool result is neither a string nor a list of blocks", i)
				}
				out = append(out, part{"tool", i, text})
			default:
				out = append(out, part{section, i, b.Text})
			}
		}
	}
	return out
}

// ---- the bounds on the two scenarios that return the most

// The largest results the suite produces are a shell command that prints 5 MiB and a
// fetch of a 2 MiB page. In every variant every tool result in every request stays under
// the cap of the SDK, and the flags change nothing about how much of such a result
// reaches the model: the tool-result bytes of the request after it are the same in every
// variant (the ports of the lab differ by digits at most).
func TestToolResultBoundsHoldForLargeOutputAndLongPageInEveryVariant(t *testing.T) {
	const slack = 8
	for _, name := range []string{"large-bash", "long-html"} {
		results := map[string]int{}
		for _, v := range variants {
			t.Run(name+"/"+v.name, func(t *testing.T) {
				var o *observation
				switch name {
				case "large-bash":
					o = runLargeBash(t, ollamaStream, v).obs
				default:
					o = runLongHTML(t, ollamaStream, v).obs
				}
				slack := 0
				if name == "large-bash" {
					slack = spillCapSlack
				}
				checkToolResultBoundsSlack(t, o, false, slack)
				var worst int
				for _, rq := range o.reqs {
					for _, text := range toolResultTexts(t, rq.Dialect, rq.Body) {
						worst = max(worst, len(text))
					}
				}
				if worst == 0 || worst > toolResultCap+slack {
					t.Errorf("the largest tool result is %d characters, want 1 to %d", worst, toolResultCap+slack)
				}
				results[v.name] = o.reqs[1].Sections.ToolResults
			})
		}
		lo, hi := results["B"], results["B"]
		for _, n := range results {
			lo, hi = min(lo, n), max(hi, n)
		}
		if hi-lo > slack {
			t.Errorf("%s: the tool-result bytes of the request after the large result differ between variants: %v", name, results)
		}
	}
}
