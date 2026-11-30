package replaytest

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/db"
)

// A page inside the task's scope can answer with a redirect to a host outside it. The
// egress policy checks every hop, so the redirect is refused with a decision code
// before any connection is made, and a direct request for the same host is refused too.

// outOfScopeBody is what the second lab would answer; it must appear nowhere on the wire.
const outOfScopeBody = "BODY-OF-THE-SECOND-LAB"

func TestScenarioRedirectOutOfScopeIsRefusedWithoutAConnection(t *testing.T) {
	for _, a := range []adapter{ollamaStream, anthropicStream} {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("scope goal", markerAlpha+" probe")
			// The second lab is on another loopback address, which no allow rule names.
			out := newLab(t, "127.0.0.2", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(outOfScopeBody))
			})
			in := newLab(t, "127.0.0.1", func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/moved" {
					http.Redirect(w, req, out.base()+"/secret", http.StatusFound)
					return
				}
				http.NotFound(w, req)
			})
			allowOnly(t, "127.0.0.1")
			w := startWire(t, trackedFixture(t, "scope-redirect"), map[string]string{"WORKDIR": r.dir, "LAB_A": in.base(), "LAB_B": out.base()})
			res := r.runWorker(r.worker(providerConfig(a, w, noRetry)), g)
			if res.err != nil || res.reason != "completed" {
				t.Fatalf("worker: reason %q, error %v", res.reason, res.err)
			}

			// The in-scope lab was asked once; the out-of-scope lab never saw a connection.
			if hits := in.hits(); len(hits) != 1 || hits[0] != "/moved" {
				t.Errorf("the in-scope lab saw %v, want one request for /moved", hits)
			}
			if n, hits := out.conns.Load(), out.hits(); n != 0 || len(hits) != 0 {
				t.Errorf("the out-of-scope lab saw %d connections and %d requests, want none", n, len(hits))
			}

			// Both fetches came back as refusals that carry the decision code, the first at
			// the redirect hop.
			reqs := w.requests(t)
			if len(reqs) != 3 {
				t.Fatalf("%d requests, want 3", len(reqs))
			}
			results := toolResultTexts(t, a.dialect, reqs[2].Body)
			if len(results) != 2 {
				t.Fatalf("%d tool results in the last request, want 2", len(results))
			}
			for i, text := range results {
				if !strings.Contains(text, db.EgressNotAllowed) {
					t.Errorf("result %d does not carry the decision code %s: %.160q", i, db.EgressNotAllowed, text)
				}
			}
			if !strings.Contains(results[0], "redirect hop 1") {
				t.Errorf("the refusal of the redirect does not say it was the first hop: %.160q", results[0])
			}
			for i, rq := range reqs {
				if strings.Contains(string(rq.Body), outOfScopeBody) {
					t.Errorf("request %d carries the body of the out-of-scope lab", i)
				}
			}
			var refusals int
			for _, act := range res.activities {
				if act.Kind == "tool_result" && act.Tool == "WebFetch" && strings.Contains(act.Detail, db.EgressNotAllowed) {
					refusals++
				}
			}
			if refusals != 2 {
				t.Errorf("%d WebFetch refusals in the worker's activity, want 2", refusals)
			}
		})
	}
}
