package replaytest

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
)

// This is the one file of the harness that names a type of the SDK: the hook that adds
// tools to an agent is typed with the SDK's tool, and no other way to offer a tool
// exists in the exported API. The import stays in this file.

const (
	manyTools    = 200
	manyToolName = "scn_tool_"
)

// offeredTool is one of the extra tools: a name, a sentence and two parameters.
func offeredTool(i int) actool.CoreTool {
	props := map[string]any{
		"target": map[string]any{"type": "string", "description": "the host or URL to work on"},
		"mode":   map[string]any{"type": "string", "description": "how to run"},
	}
	return actool.Build(actool.Spec{
		Name:        fmt.Sprintf("%s%03d", manyToolName, i),
		Description: fmt.Sprintf("Scripted helper number %d of the many-tools scenario; it does nothing.", i),
		Schema:      map[string]any{"type": "object", "properties": props},
	})
}

// offerManyTools makes every worker and planner of the process offer the extra tools
// until the test ends, and counts the cleanups the agents run.
func offerManyTools(t *testing.T) *toolCounter {
	t.Helper()
	extra := make([]actool.CoreTool, manyTools)
	for i := range extra {
		extra[i] = offeredTool(i)
	}
	c := &toolCounter{}
	prev := agent.ToolAugment()
	agent.SetToolAugment(func(_ context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		c.add(&c.augments, agentKey)
		return extra, agent.DeferredInfo{}, func() { c.add(&c.cleanups, agentKey) }
	})
	t.Cleanup(func() { agent.SetToolAugment(prev) })
	return c
}

type toolCounter struct {
	mu                 sync.Mutex
	augments, cleanups map[string]int
}

func (c *toolCounter) add(m *map[string]int, key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if *m == nil {
		*m = map[string]int{}
	}
	(*m)[key]++
}

// ragRows collects what the observer of Tool RAG reports, until the test ends.
type ragRows struct {
	mu   sync.Mutex
	rows []agent.ToolRAGObservation
}

func watchToolRAG(t *testing.T) *ragRows {
	t.Helper()
	r := &ragRows{}
	agent.SetToolRAGObserver(func(o agent.ToolRAGObservation) {
		r.mu.Lock()
		r.rows = append(r.rows, o)
		r.mu.Unlock()
	})
	t.Cleanup(func() { agent.SetToolRAGObserver(nil) })
	return r
}

func (r *ragRows) taken() []agent.ToolRAGObservation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]agent.ToolRAGObservation(nil), r.rows...)
}

// offeredNamed counts the tools of a request whose name starts with prefix.
func offeredNamed(rq request, prefix string) int {
	n := 0
	for _, name := range rq.ToolNames {
		if strings.HasPrefix(name, prefix) {
			n++
		}
	}
	return n
}

func TestScenarioManyToolsAreOfferedAndToolRAGLeavesTheRequestAlone(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("many tools goal", markerAlpha+" probe")
	counter := offerManyTools(t)
	rag := watchToolRAG(t)
	n := normaliser{dirs: []string{r.dir}}

	runs := map[string]*observation{}
	var rowsByMode = map[string][]agent.ToolRAGObservation{}
	for _, mode := range []string{"off", "observe"} {
		t.Run(mode, func(t *testing.T) {
			setFlags(t, map[string]string{"ARTEX_TOOL_RAG": mode})
			before := len(rag.taken())
			doc := trackedFixture(t, "many-tools")
			w := startWire(t, doc, r.placeholders())
			cfg := providerConfig(ollamaStream, w, noRetry)
			if out := r.sub(t).runWorker(r.sub(t).worker(cfg), g); out.err != nil || out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", out.reason, out.err)
			}
			if _, reason, err := r.sub(t).runPlanner(r.sub(t).planner(cfg), g, "many tools goal"); err != nil {
				t.Fatalf("planner: %v (%s)", err, reason)
			}
			o := &observation{sc: scenario{id: "scenario-many-tools", a: ollamaStream}, v: variant{name: "tool rag " + mode}, doc: doc, flags: effectiveFlags(),
				reqs: w.requests(t), counts: w.srv.Counts()}
			if o.counts.Unmatched != 0 || len(o.reqs) != 2 {
				t.Fatalf("unmatched %d, requests %d", o.counts.Unmatched, len(o.reqs))
			}
			runs[mode] = o
			rowsByMode[mode] = rag.taken()[before:]
			for _, rq := range o.reqs {
				if got := offeredNamed(rq, manyToolName); got != manyTools {
					t.Errorf("lane %s offered %d of the %d extra tools", rq.Lane, got, manyTools)
				}
				t.Logf("mode %s, lane %s: %d tools offered, %d bytes of tool schema in a request of %d", mode, rq.Lane, rq.Tools, rq.Sections.ToolSchema, rq.BodyBytes)
			}
		})
	}
	if t.Failed() {
		return
	}
	// The request is the same whether Tool RAG is off or observing, in bytes and in
	// structure.
	identical(t, "the many-tools run with ARTEX_TOOL_RAG off and observe", n, runs["off"], runs["observe"])

	// The tool-schema bytes are reported in the row of the run.
	for _, row := range runs["observe"].rows(t) {
		if row.Lane != "*" {
			continue
		}
		if row.Bytes.Wire == nil || !row.Bytes.Wire.ToolSchema.HasNumber() || row.Bytes.Wire.ToolSchema.Equal(0) {
			t.Errorf("the report row has no tool-schema bytes: %+v", row.Bytes.Wire)
		}
	}
	// Each extra tool costs bytes on every request: the schema section grows with the
	// tools (about 310 bytes each; the empty-graph run of the same agents carries 23 KB
	// for the worker and 29 KB for the planner for the built-in tools alone), and the
	// whole request stays under a ceiling of eight percent over what was measured.
	ceilings := map[string]int{"worker-alpha": 108000, "planner": 120500}
	for _, rq := range runs["observe"].reqs {
		if rq.Sections.ToolSchema < manyTools*250 {
			t.Errorf("lane %s: %d bytes of tool schema for %d extra tools", rq.Lane, rq.Sections.ToolSchema, manyTools)
		}
		if rq.BodyBytes > ceilings[rq.Lane] {
			t.Errorf("lane %s: the request is %d bytes, above its ceiling of %d with %d extra tools", rq.Lane, rq.BodyBytes, ceilings[rq.Lane], manyTools)
		}
	}
	// Off observes nothing; observe reports one row per agent run, with the whole host
	// list counted, and that never changed what was sent.
	if got := rowsByMode["off"]; len(got) != 0 {
		t.Errorf("ARTEX_TOOL_RAG=off produced %d observations", len(got))
	}
	got := rowsByMode["observe"]
	if len(got) != 2 {
		t.Fatalf("ARTEX_TOOL_RAG=observe produced %d observations, want one per agent run", len(got))
	}
	for _, o := range got {
		if o.HostListCount < manyTools {
			t.Errorf("%s: the observation counts %d tools of the host list, want at least %d", o.AgentKey, o.HostListCount, manyTools)
		}
	}
	// Every run assembled its tools and released them.
	counter.mu.Lock()
	defer counter.mu.Unlock()
	for _, key := range []string{"worker", "planner"} {
		if counter.augments[key] != 2 || counter.cleanups[key] != 2 {
			t.Errorf("%s: %d assemblies and %d cleanups, want 2 and 2", key, counter.augments[key], counter.cleanups[key])
		}
	}
}
