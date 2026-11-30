package replaytest

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/llmreplay"
)

// ---- usage modes (the ledger against what the server put on the wire)

// tokens is the four numbers of one call.
type tokens struct{ input, output, cacheRead, cacheWrite int }

// recordedDoc is the scripted turn as a recorded fixture, with a stand-in stamp
// so that the recorded usage mode can be served. The digests are placeholders of
// the right shape.
func recordedDoc(a adapter, g *graph, usage0, usage1 string) string {
	hex64 := strings.Repeat("ab", 32)
	stamp := fmt.Sprintf(`{"model_id":"beam:cloud","model_reported":"beam","model_digest":%s,"sdk_version":"v0.4.8","source_commit":%s,`+
		`"flags":{"ARTEX_WORKER_CONTEXT":""},"dialect":%s,"stream":true,"date":"2026-01-02","recorder_version":"1",`+
		`"lanes":{"worker-alpha":{"system_digest":%s,"tool_schema_digest":%s}}}`,
		jsonStr(hex64), jsonStr(strings.Repeat("ab", 20)), jsonStr(a.dialect), jsonStr(hex64), jsonStr(hex64))
	doc := scriptedTurn(a, g, "recorded", usage0, usage1)
	doc = strings.Replace(doc, `"provenance":{"kind":"synthetic"}`, `"provenance":{"kind":"recorded","stamp":`+stamp+`}`, 1)
	return doc
}

func TestUsageModesReachTheLedger(t *testing.T) {
	const u0, u1 = `{"input":1200,"output":40,"cache_read":100,"cache_write":10}`, `{"input":1500,"output":8}`
	for _, a := range allAdapters {
		// What the dialect can carry: the chat dialect has no field for cache writes.
		cacheWrite := 10
		if a.dialect == "openai-chat" {
			cacheWrite = 0
		}
		zero := []tokens{{}, {}}
		numbers := []tokens{{1200, 40, 100, cacheWrite}, {1500, 8, 0, 0}}
		byMode := map[string][]usageRow{}
		for _, mode := range []string{"scripted", "recorded", "absent", "reported_zero"} {
			t.Run(a.String()+"/"+mode, func(t *testing.T) {
				r := newRig(t)
				g := r.newGraph("usage goal", markerAlpha+" probe")
				doc := scriptedTurn(a, g, mode, u0, u1)
				switch mode {
				case "recorded":
					doc = recordedDoc(a, g, u0, u1)
				case "absent", "reported_zero":
					doc = scriptedTurn(a, g, mode, "", "")
				}
				w := startWire(t, doc, r.placeholders())
				if out := r.runWorker(r.worker(providerConfig(a, w, noRetry)), g); out.err != nil || out.reason != "completed" {
					t.Fatalf("worker run: reason %q, error %v", out.reason, out.err)
				}
				rows := r.usageRows(g)
				byMode[mode] = rows
				want := numbers
				if mode == "absent" || mode == "reported_zero" {
					want = zero
				}
				if len(rows) != 2 {
					t.Fatalf("%d usage rows, want 2", len(rows))
				}
				for i, row := range rows {
					got := tokens{row.Input, row.Output, row.CacheRead, row.CacheWrite}
					if got != want[i] {
						t.Errorf("row %d: tokens %+v, want %+v", i, got, want[i])
					}
				}
				ex := w.exchanges()
				provider, fixture, err := llmreplay.ObservedUsage(ex, true)
				if err != nil {
					t.Fatal(err)
				}
				cells := func(u llmreplay.RowUsage) []llmreplay.Count {
					return []llmreplay.Count{u.Input, u.Output, u.CacheRead, u.CacheWrite}
				}
				switch mode {
				case "scripted":
					for _, c := range cells(provider) {
						if c.Source() != llmreplay.SourceAbsent || c.HasNumber() {
							t.Errorf("a hand-written fixture reports no provider tokens: %v", c)
						}
					}
					if fixture == nil || !fixture.Input.Equal(2700) || !fixture.Output.Equal(48) || fixture.Input.Source() != llmreplay.SourceFixtureScripted {
						t.Errorf("fixture usage cells: %+v", fixture)
					}
				case "recorded":
					if !provider.Input.Equal(2700) || provider.Input.Source() != llmreplay.SourceProviderReportedRecorded || fixture != nil {
						t.Errorf("recorded usage cells: %v, fixture %v", provider.Input, fixture)
					}
					if na, _, err := llmreplay.ObservedUsage(ex, false); err != nil || na.Input.Source() != llmreplay.SourceRecordedNotApplicable || na.Input.HasNumber() {
						t.Errorf("recorded usage for a run whose request differs: %v, %v", na.Input, err)
					}
				case "absent", "reported_zero":
					wantSource := llmreplay.SourceAbsent
					if mode == "reported_zero" {
						wantSource = llmreplay.SourceReportedZero
					}
					for _, c := range cells(provider) {
						if c.Source() != wantSource || c.HasNumber() {
							t.Errorf("cell %v, want source %s and no number", c, wantSource)
						}
					}
				}
			})
		}
		// The table cannot tell absent from reported zero; the server's observation can.
		if x, y := byMode["absent"], byMode["reported_zero"]; len(x) == 2 && len(y) == 2 {
			for i := range x {
				if (tokens{x[i].Input, x[i].Output, x[i].CacheRead, x[i].CacheWrite}) != (tokens{y[i].Input, y[i].Output, y[i].CacheRead, y[i].CacheWrite}) {
					t.Errorf("%s: the ledger rows of absent and reported_zero differ", a)
				}
			}
		}
	}
}

// ---- wire requests against ledger rows

// laneRoles maps a fixture lane to the agent lane its usage rows carry.
var laneRoles = map[string]string{"worker-alpha": "worker", "planner": "planner"}

func wireByLane(reqs []request) map[string]int {
	out := map[string]int{}
	for _, rq := range reqs {
		out[rq.Lane]++
	}
	return out
}

func rowsByRole(rows []usageRow) map[string]int {
	out := map[string]int{}
	for _, u := range rows {
		out[u.Worker]++
	}
	return out
}

// Wire requests are at least the ledger rows of the lane; they are equal when
// no fault is scripted and the SDK retries are off; SDK retries add wire
// requests without rows, by design.
func TestWireRequestsAgainstLedgerRows(t *testing.T) {
	for _, a := range allAdapters {
		t.Run(a.String()+"/no fault and no SDK retries: equal per lane", func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("cross-check goal", markerAlpha+" probe")
			doc := fixtureDoc("cross-check", jsonOf(a.dialect), "scripted", []string{"node_detail"},
				laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn",
					toolStep(`{"input":10,"output":2}`, call("node_detail", fmt.Sprintf(`{"id":%d}`, g.intent.ID))),
					textStep("worker done", `{"input":12,"output":3}`)),
				laneDoc("planner", `{"session_role":"planner"}`, false, "end_turn", textStep("planner done", `{"input":14,"output":4}`)))
			w := startWire(t, doc, r.placeholders())
			cfg := providerConfig(a, w, noRetry)
			if out := r.runWorker(r.worker(cfg), g); out.err != nil {
				t.Fatalf("worker: %v", out.err)
			}
			if _, reason, err := r.runPlanner(r.planner(cfg), g, "cross-check goal"); err != nil {
				t.Fatalf("planner: %v (%s)", err, reason)
			}
			wire, rows := wireByLane(w.requests(t)), rowsByRole(r.usageRows(g))
			if wire["worker-alpha"] != 2 || wire["planner"] != 1 || len(wire) != 2 {
				t.Fatalf("wire requests by lane: %v", wire)
			}
			for lane, role := range laneRoles {
				if wire[lane] != rows[role] {
					t.Errorf("lane %s: %d wire requests and %d ledger rows for role %s", lane, wire[lane], rows[role], role)
				}
			}
			for _, u := range r.usageRows(g) {
				if u.Attempt != 0 || u.Status != "ok" || u.Reason != "completed" {
					t.Errorf("row %+v: attempt, status and reason of an unfaulted first call", u)
				}
			}
		})
		t.Run(a.String()+"/SDK retries add wire requests without rows", func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("retry cross-check goal", markerAlpha+" probe")
			doc := fixtureDoc("retry-cross-check", jsonOf(a.dialect), "scripted", []string{"node_detail"},
				laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail",
					faultStep(status(503, "transient")), faultStep(status(503, "transient")), textStep("recovered", `{"input":12,"output":3}`)))
			w := startWire(t, doc, r.placeholders())
			if out := r.runWorker(r.worker(providerConfig(a, w, fastRetry)), g); out.err != nil || out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", out.reason, out.err)
			}
			wire, rows := wireByLane(w.requests(t)), r.usageRows(g)
			if wire["worker-alpha"] != 3 || len(rows) != 1 {
				t.Fatalf("%d wire requests and %d ledger rows, want 3 and 1", wire["worker-alpha"], len(rows))
			}
			if wire["worker-alpha"] < len(rows) {
				t.Errorf("wire requests (%d) fewer than ledger rows (%d)", wire["worker-alpha"], len(rows))
			}
		})
	}
}

// ---- tool lists against what the agents offer

// The linter's tool lists are data. This test compares them with the tools the
// real worker and planner put on the wire and with the catalog of built-in
// tools, so a tool added later is not scriptable by default: it is on neither
// list, and the test names it.
func TestToolListsCoverWhatTheAgentsOffer(t *testing.T) {
	listed := map[string]string{}
	for list, names := range map[string][]string{"allowed": llmreplay.AllowedTools(), "server-only": llmreplay.ServerOnlyTools(), "refused": llmreplay.RefusedTools()} {
		for _, n := range names {
			if other, dup := listed[n]; dup {
				t.Errorf("tool %s is on the %s list and on the %s list", n, other, list)
			}
			listed[n] = list
		}
	}

	r := newRig(t)
	g := r.newGraph("tool list goal", markerAlpha+" probe")
	doc := fixtureDoc("tool-lists", jsonOf("openai-chat"), "scripted", []string{"node_detail"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn", textStep("worker done", "")),
		laneDoc("planner", `{"session_role":"planner"}`, false, "end_turn", textStep("planner done", "")))
	w := startWire(t, doc, r.placeholders())
	cfg := providerConfig(ollamaComplete, w, noRetry)
	if out := r.runWorker(r.worker(cfg), g); out.err != nil {
		t.Fatalf("worker: %v", out.err)
	}
	if _, reason, err := r.runPlanner(r.planner(cfg), g, "tool list goal"); err != nil {
		t.Fatalf("planner: %v (%s)", err, reason)
	}
	offered := map[string][]string{} // tool -> where it is offered
	for _, rq := range w.requests(t) {
		for _, n := range rq.ToolNames {
			offered[n] = appendOnce(offered[n], "the "+rq.Lane+" lane on the wire")
		}
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		offered[seed.Key] = appendOnce(offered[seed.Key], "the built-in catalog for "+strings.Join(seed.Agents, "/"))
	}
	// The tool set also hands its logic to the host's cross-task tools under the
	// name the tool has in code; a later change could offer one of them as it is.
	ts := agent.NewToolSet(nil, "replay")
	for _, tool := range []interface{ Name() string }{
		ts.GraphOverviewTool(), ts.ListFindingsTool(), ts.GetWorkerTraceTool(), ts.ListWorkerTracesTool(),
		ts.SearchWorkerTracesTool(), ts.NodeDetailTool(), ts.AddHintTool(),
	} {
		offered[tool.Name()] = appendOnce(offered[tool.Name()], "an exported accessor of the tool set")
	}
	var names []string
	for n := range offered {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) < 20 {
		t.Fatalf("only %d tools were offered; the harness did not see the agents' tools", len(names))
	}
	for _, n := range names {
		if _, ok := listed[n]; !ok && !strings.HasPrefix(n, "mcp__") {
			t.Errorf("tool %q is offered (%s) and is on no list of the linter: it would stay unscriptable by the fallback rule, but a decision is missing", n, strings.Join(offered[n], "; "))
		}
	}
}

func appendOnce(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
