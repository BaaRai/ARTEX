package replaytest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// An empty graph is a task with nothing in it: no intent, no fact, no finding, no
// asset. Both agents must start on it without an error, and what the host sends them
// must hold no section that is null: a null section reads to a model as a missing
// instruction, and to a template as a crash.

// newEmptyGraph is a task with nothing in it.
func (r *rig) newEmptyGraph(goal string) *graph {
	r.t.Helper()
	task, err := r.d.CreateTaskWithOptions("replay task", goal, db.TaskCreateOptions{})
	if err != nil {
		r.t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	r.t.Cleanup(func() {
		if _, err := r.d.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, strconv.FormatInt(task.ID, 10)); err != nil {
			r.t.Errorf("remove the usage rows: %v", err)
		}
		if err := r.d.DeleteTask(task.ID); err != nil {
			r.t.Errorf("remove the task: %v", err)
		}
	})
	return &graph{task: task, ts: r.d.Exploration(task.ExplorationID)}
}

// nullSections lists the sections of a request that are null or missing: the wire's own
// fields, and the members of the JSON objects the host renders into a message (the
// situation of the planner, the launch of a worker), at their top level. A nested null
// is a field without a value, as the coverage percentage of a task with no scope is.
func nullSections(t reporter, dialect string, body []byte) []string {
	t.Helper()
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(body, &wire); err != nil {
		return []string{"the body is not a JSON object"}
	}
	var out []string
	required := []string{"messages", "tools"}
	if dialect == "anthropic-messages" {
		required = append(required, "system")
	}
	for _, k := range required {
		if v, ok := wire[k]; !ok || strings.TrimSpace(string(v)) == "null" || strings.TrimSpace(string(v)) == "[]" {
			out = append(out, "the "+k+" field is null, empty or missing")
		}
	}
	for _, p := range textParts(t, dialect, body) {
		if p.section == "tool" || p.section == "tool_use" {
			continue
		}
		for _, line := range strings.Split(p.text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "{") {
				continue
			}
			var obj map[string]json.RawMessage
			if json.Unmarshal([]byte(line), &obj) != nil {
				continue
			}
			for k, v := range obj {
				if strings.TrimSpace(string(v)) == "null" {
					out = append(out, fmt.Sprintf("a rendered section %q of the %s text is null", k, p.section))
				}
			}
		}
	}
	return out
}

// emptyGraphCeilings are the largest request an agent sends on an empty graph, per
// role: the prompt and the tool schemas, and no graph at all (measured 37.8 KB and 49.3 KB,
// eight percent headroom).
var emptyGraphCeilings = map[string]int{"worker-alpha": 41000, "planner": 53300}

func TestScenarioEmptyGraphLaunchesCleanLegacyAndCompact(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		for _, v := range []variant{variants[0], variants[1]} { // B, and C1 (compact launch)
			t.Run(a.String()+"/"+v.name, func(t *testing.T) {
				setFlags(t, v.flags)
				r := newRig(t)
				wg := r.newGraph("empty graph goal", markerAlpha+" probe") // one intent, nothing else
				wp := r.newEmptyGraph("empty graph goal")                  // no node at all
				w := startWire(t, trackedFixture(t, "empty-graph"), r.placeholders())
				cfg := providerConfig(a, w, noRetry)
				if out := r.runWorker(r.worker(cfg), wg); out.err != nil || out.reason != "completed" {
					t.Fatalf("worker on an empty graph: reason %q, error %v", out.reason, out.err)
				}
				if _, reason, err := r.runPlanner(r.planner(cfg), wp, "empty graph goal"); err != nil {
					t.Fatalf("planner on an empty graph: %v (%s)", err, reason)
				}
				reqs := w.requests(t)
				if len(reqs) != 2 {
					t.Fatalf("%d requests, want one per agent", len(reqs))
				}
				for _, rq := range reqs {
					for _, n := range nullSections(t, a.dialect, rq.Body) {
						t.Errorf("lane %s: %s", rq.Lane, n)
					}
					if limit := emptyGraphCeilings[rq.Lane]; rq.BodyBytes > limit {
						t.Errorf("lane %s: the request is %d bytes, above its ceiling of %d on an empty graph", rq.Lane, rq.BodyBytes, limit)
					}
					t.Logf("lane %s: %d bytes (system %d, messages %d, tool schema %d)", rq.Lane, rq.BodyBytes, rq.Sections.System, rq.Sections.Messages, rq.Sections.ToolSchema)
				}
				if reqs[0].Sections.Messages > compactLaunchCeiling {
					t.Errorf("the worker's message section is %d bytes, above the compact ceiling of %d", reqs[0].Sections.Messages, compactLaunchCeiling)
				}
				if c := w.srv.Counts(); c.Unmatched != 0 {
					t.Errorf("%d unmatched requests", c.Unmatched)
				}
			})
		}
	}
}

// The check finds what it is for: a request with a null section fails it.
func TestScenarioEmptyGraphNullSectionCheckSeesANull(t *testing.T) {
	bad := `{"model":"m","messages":[{"role":"user","content":"x\n{\"goals\":null,\"task\":{\"pct\":null}}"}],"tools":null}`
	var rec recorder
	got := nullSections(&rec, "openai-chat", []byte(bad))
	joined := strings.Join(got, "; ")
	if !strings.Contains(joined, "tools") || !strings.Contains(joined, `"goals"`) || strings.Contains(joined, "pct") {
		t.Fatalf("findings: %v", got)
	}
}
