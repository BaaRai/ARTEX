package llmreplay

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The reordered-arrival checks: one fixed set of requests, sent to the server
// in many different orders, must give every session the same answers. Lane
// choice depends on the request's own content, never on arrival order.

type reorderSession struct {
	id     string
	lane   string // the lane its requests must reach
	marker string
	tools  bool
}

var reorderSessions = []reorderSession{
	{"exp1-worker-i1", "alpha", "MARK-ALPHA", true},
	{"exp1-worker-i2", "alpha", "MARK-ALPHA", true}, // same lane, own step counter
	{"exp1-worker-i3", "beta", "MARK-BETA", true},
	{"exp1-planner", "plan", "", true},
	{"exp1-compactor", "sum", "", false},
}

const reorderRequestsPerSession = 3

func reorderFixture() string {
	steps := func(lane string) []string {
		var out []string
		for i := 0; i < reorderRequestsPerSession; i++ {
			out = append(out, textStep(fmt.Sprintf("%s-%d", lane, i), fmt.Sprintf(`{"input":%d,"output":%d}`, 100+i, 5+i)))
		}
		return out
	}
	return fixtureDoc(`"openai-chat"`, "scripted",
		laneDoc("sum", `{"session_role":"compactor","tools_absent":true}`, true, "fail", steps("sum")...),
		laneDoc("alpha", `{"session_role":"worker","contains":"MARK-ALPHA"}`, true, "fail", steps("alpha")...),
		laneDoc("beta", `{"session_role":"worker","contains":"MARK-BETA"}`, true, "fail", steps("beta")...),
		laneDoc("plan", `{"session_role":"planner","tools_present":true}`, true, "fail", steps("plan")...))
}

func (rs reorderSession) request() (body string) {
	var tools []string
	if rs.tools {
		tools = []string{"list_facts"}
	}
	return oaBody(false, "system text", "user text "+rs.marker, tools...)
}

// answers maps a session id to the bodies it received, in the order it sent.
type answers map[string][]string

// runSequential sends the requests one at a time in the given arrival order: a
// slice of session indexes, each index sending that session's next request.
func runSequential(t *testing.T, s *Server, order []int) answers {
	t.Helper()
	got := answers{}
	for _, idx := range order {
		rs := reorderSessions[idx]
		rec := do(t, s, pathOpenAI, rs.request(), session(rs.id))
		got[rs.id] = append(got[rs.id], fmt.Sprintf("%d %s", rec.Code, respBody(t, rec)))
	}
	return got
}

// runConcurrent starts one goroutine per session, in the given order, each
// sending its requests in sequence with seeded pauses between them, so
// requests of different sessions really overlap and interleave.
func runConcurrent(t *testing.T, s *Server, perm []int, rng *rand.Rand) answers {
	t.Helper()
	ts := httptest.NewServer(s)
	defer ts.Close()
	client := ts.Client()
	pauses := make([][]time.Duration, len(reorderSessions))
	for i := range pauses {
		for k := 0; k < reorderRequestsPerSession; k++ {
			pauses[i] = append(pauses[i], time.Duration(rng.Intn(400))*time.Microsecond)
		}
	}
	results := make([][]string, len(reorderSessions))
	var wg sync.WaitGroup
	for _, idx := range perm {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs := reorderSessions[idx]
			for k := 0; k < reorderRequestsPerSession; k++ {
				time.Sleep(pauses[idx][k])
				req, err := http.NewRequest(http.MethodPost, ts.URL+pathOpenAI, strings.NewReader(rs.request()))
				if err != nil {
					results[idx] = append(results[idx], "error: "+err.Error())
					return
				}
				req.Header.Set("X-Session", rs.id)
				resp, err := client.Do(req)
				if err != nil {
					results[idx] = append(results[idx], "error: "+err.Error())
					return
				}
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					results[idx] = append(results[idx], "error: "+err.Error())
					return
				}
				results[idx] = append(results[idx], fmt.Sprintf("%d %s", resp.StatusCode, b))
			}
		}()
	}
	wg.Wait()
	got := answers{}
	for i, rs := range reorderSessions {
		got[rs.id] = results[i]
	}
	return got
}

// expectedAnswers are what a session must get whatever the order: the text
// "<lane>-<k>" for its k-th request.
func expectedText(rs reorderSession, k int) string { return fmt.Sprintf("%s-%d", rs.lane, k) }

// violations compares what every session received with the script and, when
// ref is not nil, with the first run's raw bodies.
func violations(t *testing.T, label string, got, ref answers) []string {
	t.Helper()
	var out []string
	for _, rs := range reorderSessions {
		bodies := got[rs.id]
		if len(bodies) != reorderRequestsPerSession {
			out = append(out, fmt.Sprintf("%s: session %s got %d answers", label, rs.id, len(bodies)))
			continue
		}
		for k, b := range bodies {
			code, body, _ := strings.Cut(b, " ")
			if code != "200" {
				out = append(out, fmt.Sprintf("%s: session %s request %d: status %s", label, rs.id, k, code))
				continue
			}
			text, _, _, _ := oaText(t, body)
			if text != expectedText(rs, k) {
				out = append(out, fmt.Sprintf("%s: session %s request %d answered %q, want %q", label, rs.id, k, text, expectedText(rs, k)))
			}
			if ref != nil && ref[rs.id][k] != b {
				out = append(out, fmt.Sprintf("%s: session %s request %d differs byte for byte from the first run", label, rs.id, k))
			}
		}
	}
	return out
}

// randomOrder returns a seeded arrival order: every session index
// reorderRequestsPerSession times, shuffled. A session's k-th appearance is
// its k-th request.
func randomOrder(rng *rand.Rand) []int {
	var order []int
	for i := range reorderSessions {
		for k := 0; k < reorderRequestsPerSession; k++ {
			order = append(order, i)
		}
	}
	rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	return order
}

// summary is the deterministic summary of a run: one line per exchange, sorted
// by lane and step, without arrival numbers or timing.
func summary(ex []Exchange) string {
	lines := make([]string, len(ex))
	for i, e := range ex {
		lines[i] = fmt.Sprintf("%s/%d status=%d stream=%v bytes=%d tools=%d usage=%+v", e.Lane, e.Step, e.Status, e.Stream, e.BodyBytes, e.Tools, e.Usage)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

const reorderSeeds = 50

func TestReorderedArrivalGivesEverySessionTheSameAnswers(t *testing.T) {
	var refSeq, refConc answers
	var refSummary string
	for seed := int64(0); seed < reorderSeeds; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := newServer(t, reorderFixture())
		got := runSequential(t, s, randomOrder(rng))
		if refSeq == nil {
			refSeq, refSummary = got, summary(s.Exchanges())
		}
		if vs := violations(t, fmt.Sprintf("sequential seed %d", seed), got, refSeq); len(vs) > 0 {
			t.Fatalf("%s", strings.Join(vs, "\n"))
		}
		if sum := summary(s.Exchanges()); sum != refSummary {
			t.Fatalf("sequential seed %d: the summary depends on arrival order:\n%s\n--- vs ---\n%s", seed, sum, refSummary)
		}
		s.CheckClean(t)
	}
	for seed := int64(0); seed < reorderSeeds; seed++ {
		rng := rand.New(rand.NewSource(1000 + seed))
		s := newServer(t, reorderFixture())
		perm := rng.Perm(len(reorderSessions))
		got := runConcurrent(t, s, perm, rng)
		if refConc == nil {
			refConc = got
		}
		if vs := violations(t, fmt.Sprintf("concurrent seed %d", seed), got, refConc); len(vs) > 0 {
			t.Fatalf("%s", strings.Join(vs, "\n"))
		}
		if sum := summary(s.Exchanges()); sum != refSummary {
			t.Fatalf("concurrent seed %d: the summary depends on arrival order:\n%s\n--- vs ---\n%s", seed, sum, refSummary)
		}
		s.CheckClean(t)
	}
	// Sequential and concurrent runs agree with each other too.
	for _, rs := range reorderSessions {
		for k := range refSeq[rs.id] {
			if refSeq[rs.id][k] != refConc[rs.id][k] {
				t.Fatalf("session %s request %d differs between a sequential and a concurrent run", rs.id, k)
			}
		}
	}
}

// arrivalOrderPick replaces lane matching by arrival order: the n-th request
// that reaches the server goes to lane n mod lanes, whatever it says. It is
// the broken selector the reordered-arrival check must catch.
func arrivalOrderPick(s *Server) func(*requestInfo) *laneState {
	var n atomic.Int64
	return func(*requestInfo) *laneState {
		return s.lanes[int(n.Add(1)-1)%len(s.lanes)]
	}
}

// reorderViolationsWithArrivalOrder runs the sequential check with lane
// matching replaced by arrival order and returns every violation found.
func reorderViolationsWithArrivalOrder(t *testing.T) []string {
	t.Helper()
	var all []string
	for seed := int64(0); seed < reorderSeeds; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := newServer(t, reorderFixture())
		s.pick = arrivalOrderPick(s)
		got := runSequential(t, s, randomOrder(rng))
		all = append(all, violations(t, fmt.Sprintf("arrival-order seed %d", seed), got, nil)...)
	}
	return all
}

func TestArrivalOrderSelectionFailsTheReorderCheck(t *testing.T) {
	vs := reorderViolationsWithArrivalOrder(t)
	if len(vs) == 0 {
		t.Fatal("the reordered-arrival check did not notice lane matching replaced by arrival order")
	}
	t.Logf("arrival-order selection produced %d violations over %d orders; first: %s", len(vs), reorderSeeds, vs[0])
}

func TestSameFixtureRunTwiceGivesIdenticalAnswers(t *testing.T) {
	order := randomOrder(rand.New(rand.NewSource(7)))
	run := func() (answers, string) {
		s := newServer(t, reorderFixture())
		got := runSequential(t, s, order)
		return got, summary(s.Exchanges())
	}
	a, sa := run()
	b, sb := run()
	if sa != sb {
		t.Fatalf("summaries differ:\n%s\n---\n%s", sa, sb)
	}
	if vs := violations(t, "second run", b, a); len(vs) > 0 {
		t.Fatal(strings.Join(vs, "\n"))
	}
}
