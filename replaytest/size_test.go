package replaytest

import (
	"fmt"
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
