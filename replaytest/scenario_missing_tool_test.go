package replaytest

import (
	"strings"
	"testing"
)

// A model can call a tool that exists in the platform and is not offered to this
// agent, or one that exists nowhere. The host must answer with an error result and let
// the session go on: no panic, no tool run, nothing written.

func TestScenarioMissingToolGetsAnErrorResultAndTheSessionContinues(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("missing tool goal", markerAlpha+" probe")
			w := startWire(t, trackedFixture(t, "missing-tool"), r.placeholders())
			cfg := providerConfig(a, w, noRetry)

			out := r.runWorker(r.worker(cfg), g)
			if out.err != nil || out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", out.reason, out.err)
			}
			var used, errs, final int
			for _, act := range out.activities {
				switch {
				case act.Kind == "tool_use":
					used++
				case act.Kind == "tool_result" && strings.HasPrefix(act.Summary, "Error"):
					errs++
				case act.Kind == "result" && strings.HasPrefix(act.Summary, "Both tools were refused"):
					final++
				}
			}
			if used != 2 || errs != 2 || final != 1 {
				t.Errorf("worker: %d tool calls, %d error results and %d final texts, want 2, 2 and 1", used, errs, final)
			}
			if out.writes.Facts != 0 {
				t.Errorf("worker: %d facts written by refused tools", out.writes.Facts)
			}

			_, reason, err := r.runPlanner(r.planner(cfg), g, "missing tool goal")
			if err != nil {
				t.Fatalf("planner: %v (%s)", err, reason)
			}

			reqs := w.requests(t)
			if len(reqs) != 4 {
				t.Fatalf("%d requests, want two per agent", len(reqs))
			}
			// The tools the scripts called are not in the lists the agents were offered.
			for _, c := range []struct {
				lane string
				tool string
			}{{"worker-alpha", "graph_overview"}, {"worker-alpha", "Glob"}, {"planner", "record_fact"}} {
				for _, rq := range lane(reqs, c.lane) {
					for _, name := range rq.ToolNames {
						if name == c.tool {
							t.Errorf("lane %s was offered %s: the scenario does not test a missing tool", c.lane, c.tool)
						}
					}
				}
			}
			// Each agent's second request carries an error result for each missing tool, and the
			// error says which tool it is about.
			for _, c := range []struct {
				lane  string
				tools []string
			}{{"worker-alpha", []string{"graph_overview", "Glob"}}, {"planner", []string{"record_fact"}}} {
				second := lane(reqs, c.lane)[1]
				texts := toolResultTexts(t, a.dialect, second.Body)
				if len(texts) != len(c.tools) {
					t.Errorf("lane %s: %d tool results in the second request, want %d", c.lane, len(texts), len(c.tools))
					continue
				}
				for i, text := range texts {
					if !strings.Contains(text, c.tools[i]) {
						t.Errorf("lane %s: the error result %d does not name %s: %.120q", c.lane, i, c.tools[i], text)
					}
					t.Logf("lane %s: %.100q", c.lane, text)
				}
			}
			// Nothing was written by the planner's call: no fact carries the scripted text.
			var facts int
			if err := r.d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload::jsonb->>'summary'='FIXTURE-MISSING-TOOL-FACT'`, g.task.ExplorationID).Scan(&facts); err != nil {
				t.Fatal(err)
			}
			if facts != 0 {
				t.Errorf("%d facts were written by a tool the planner is not offered", facts)
			}
			if c := w.srv.Counts(); c.Unmatched != 0 {
				t.Errorf("%d unmatched requests", c.Unmatched)
			}
		})
	}
}
