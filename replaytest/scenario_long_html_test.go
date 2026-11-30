package replaytest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// ---- lab servers: loopback targets with hit and connection counters

// lab is a target the harness owns: an HTTP server on a loopback address, with the
// number of connections it accepted and the requests it saw.
type lab struct {
	srv   *httptest.Server
	conns atomic.Int64
	mu    sync.Mutex
	paths []string
}

type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}

// newLab starts a lab on ip (127.0.0.1, 127.0.0.2: all of 127/8 is loopback).
func newLab(t *testing.T, ip string, handler http.HandlerFunc) *lab {
	t.Helper()
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatalf("lab listen %s: %v", ip, err)
	}
	l := &lab{}
	l.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.paths = append(l.paths, r.URL.RequestURI())
		l.mu.Unlock()
		handler(w, r)
	}))
	l.srv.Listener = countingListener{ln, &l.conns}
	l.srv.Start()
	t.Cleanup(l.srv.Close)
	return l
}

func (l *lab) base() string { return l.srv.URL }

func (l *lab) hits() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.paths...)
}

// allowOnly makes the egress policy of the process admit the given addresses and
// nothing else, with no control-plane address and no database to protect, until the
// test ends. Without a policy every fetch is refused.
func allowOnly(t *testing.T, ips ...string) {
	t.Helper()
	var allow []db.AssetInterceptRule
	for i, ip := range ips {
		allow = append(allow, db.AssetInterceptRule{ID: int64(i + 1), Enabled: true, Kind: "exact_ip", Pattern: ip, Action: "allow"})
	}
	loader := func(context.Context, int64) (block, allowed []db.AssetInterceptRule, err error) {
		return nil, allow, nil
	}
	agent.SetTargetPolicy(loader, agent.ControlPlane{DBCaptured: true}, false)
	t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false) })
	// No proxy variable may send a fetch of the lab anywhere else.
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}
}

// ---- long HTML

const longHTMLBytes = 2 << 20

func longPage(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString("<html><head><title>Long page</title></head><body><h1>Long page</h1>\n")
	for i := 0; b.Len() < longHTMLBytes; i++ {
		fmt.Fprintf(&b, "<p>Paragraph %d of the long page, with words that make a line of readable text.</p>\n", i)
	}
	b.WriteString("</body></html>\n")
	_, _ = w.Write([]byte(b.String()))
}

// longHTMLRequestCeiling is the most the request that carries the fetched page may be
// (measured 68 KB with 29.8 KB of tool result; eight percent headroom).
const longHTMLRequestCeiling = 75000

// longHTMLRun is one run of the scenario's worker under a variant.
type longHTMLRun struct {
	r   *rig
	g   *graph
	obs *observation
	out outcome
	lab *lab
}

func runLongHTML(t *testing.T, a adapter, v variant) *longHTMLRun {
	t.Helper()
	setFlags(t, v.flags)
	r := newRig(t)
	g := r.newGraph("long html goal", markerAlpha+" probe")
	l := newLab(t, "127.0.0.1", longPage)
	allowOnly(t, "127.0.0.1")
	doc := trackedFixture(t, "long-html")
	w := startWire(t, doc, map[string]string{"WORKDIR": r.dir, "LAB_A": l.base()})
	out := r.runWorker(r.worker(providerConfig(a, w, noRetry)), g)
	o := &observation{sc: scenario{id: "scenario-long-html", a: a}, v: v, doc: doc, flags: effectiveFlags(), reqs: w.requests(t), usage: r.usageRows(g), counts: w.srv.Counts(), reason: out.reason}
	return &longHTMLRun{r: r, g: g, obs: o, out: out, lab: l}
}

// traceCall reads the trace of the intent through the worker's own trace tool, the
// way a planner or a later worker would, and returns the decoded answer and its size.
func traceCall(t *testing.T, g *graph, input string) (step map[string]any, size int) {
	t.Helper()
	res, err := agent.NewToolSet(g.ts, "worker").GetWorkerTraceTool().Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("trace tool: %v", err)
	}
	raw := res.Flatten()
	var out struct {
		Steps []map[string]any `json:"steps"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || len(out.Steps) != 1 {
		t.Fatalf("trace tool answer: %d steps, error %v: %.200q", len(out.Steps), err, raw)
	}
	return out.Steps[0], len(raw)
}

func TestScenarioLongHTMLFetchAndTraceStayWithinBoundsAndEvidenceIsComplete(t *testing.T) {
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			run := runLongHTML(t, ollamaStream, v)
			if run.out.err != nil || run.out.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", run.out.reason, run.out.err)
			}
			if hits := run.lab.hits(); len(hits) != 1 || hits[0] != "/long.html" || run.lab.conns.Load() != 1 {
				t.Fatalf("the lab saw %v on %d connections, want one fetch of /long.html", hits, run.lab.conns.Load())
			}
			reqs := run.obs.reqs
			if len(reqs) != 2 {
				t.Fatalf("%d requests, want 2", len(reqs))
			}
			// The fetched page never reaches a request beyond the cap, and the request stays
			// far from the 2 MiB of the page.
			checkToolResultBounds(t, run.obs, false)
			if reqs[1].BodyBytes > longHTMLRequestCeiling {
				t.Errorf("the request after the fetch is %d bytes, above its ceiling of %d", reqs[1].BodyBytes, longHTMLRequestCeiling)
			}
			texts := toolResultTexts(t, "openai-chat", reqs[1].Body)
			if len(texts) != 1 || !strings.Contains(texts[0], "[200 OK] "+run.lab.base()+"/long.html") || !strings.Contains(texts[0], "Paragraph 0 of the long page") {
				t.Fatalf("the fetch result is not the page: %d results", len(texts))
			}

			// The host stores the fetch result as an activity; the stored evidence is the whole
			// result the model was given (framing apart), and nothing of it is changed.
			var stepID int64
			var detail string
			for _, a := range run.out.activities {
				if a.Kind == "tool_result" && a.Tool == "WebFetch" {
					a.NodeID = &run.g.intent.ID
					id, err := run.g.ts.AppendActivity(a)
					if err != nil {
						t.Fatalf("store the activity: %v", err)
					}
					stepID, detail = id, a.Detail
				}
			}
			if stepID == 0 {
				t.Fatal("the run emitted no tool result for the fetch")
			}
			stored, err := run.g.ts.ActivityDetail(stepID)
			if err != nil || stored != detail || len(stored) == 0 {
				t.Fatalf("stored detail %d bytes (error %v), emitted %d bytes", len(stored), err, len(detail))
			}
			if !strings.Contains(texts[0], stored) {
				t.Errorf("the stored evidence (%d bytes) is not the whole result the model was given", len(stored))
			}

			// The trace of it: with bounded context every slice and every answer is bounded and
			// the slices put together are the stored evidence; without it the tool returns the
			// evidence whole (reported, not bounded).
			in := fmt.Sprintf(`{"intent_id":%d,"step_ids":[%d]`, run.g.intent.ID, stepID)
			if v.flags["ARTEX_BOUNDED_CONTEXT"] != "1" {
				step, size := traceCall(t, run.g, in+"}")
				if d, _ := step["detail"].(string); d != stored {
					t.Errorf("legacy trace returned %d bytes of detail for %d stored", len(d), len(stored))
				}
				t.Logf("%s: legacy trace answer of %d bytes (not bounded)", v.name, size)
				return
			}
			var all strings.Builder
			pages := 0
			for offset := 0; ; pages++ {
				if pages > len(stored) {
					t.Fatal("the trace does not advance")
				}
				step, size := traceCall(t, run.g, fmt.Sprintf(`%s,"offset":%d}`, in, offset))
				d, _ := step["detail"].(string)
				if enc, _ := json.Marshal(d); len(enc) > traceResultBound {
					t.Errorf("page %d: the slice is %d bytes encoded, above the trace bound of %d", pages, len(enc), traceResultBound)
				}
				if size > 16*1024 {
					t.Errorf("page %d: the answer is %d bytes, above 16 KiB", pages, size)
				}
				all.WriteString(d)
				next := int(step["next_offset"].(float64))
				if more, _ := step["has_more"].(bool); !more {
					break
				}
				if next <= offset {
					t.Fatalf("page %d: next offset %d does not advance from %d", pages, next, offset)
				}
				offset = next
			}
			if all.String() != stored {
				t.Errorf("the %d slices put together are %d bytes, the stored evidence %d", pages+1, all.Len(), len(stored))
			}
			if pages+1 < 5 {
				t.Errorf("the evidence came back in %d slices; it is not paged", pages+1)
			}
			t.Logf("%s: %d slices of at most %d bytes carry the %d bytes of stored evidence", v.name, pages+1, traceResultBound, len(stored))
		})
	}
}
