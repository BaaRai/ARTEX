package server

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

// Controlled local exploit exercise, not evidence against an external target.
func TestTrafficReplayAuthorizedStateChangeThreeTimesPG(t *testing.T) {
	g := newGateServer(t)
	previousBinding := g.m.pg.GetBool(settingAgentTrafficBinding, defaultAgentTrafficBinding)
	if err := g.m.pg.SetBool(settingAgentTrafficBinding, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.SetBool(settingAgentTrafficBinding, previousBinding) })
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	store, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	g.m.traffic = store
	t.Cleanup(func() {
		_ = store.Close()
		g.m.traffic = nil
	})

	var balance atomic.Int64
	var debits atomic.Int64
	balance.Store(100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/baseline" {
			_, _ = fmt.Fprintf(w, "balance=%d", balance.Load())
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/transfer" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value != "alice-cookie" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, "insufficient authorization; balance=%d debits=%d", balance.Load(), debits.Load())
			return
		}
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("amount") != "7" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		debits.Add(1)
		remaining := balance.Add(-7)
		_, _ = fmt.Fprintf(w, "alice debit confirmed; balance=%d debits=%d", remaining, debits.Load())
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	ctx := gatedCtx(task, 0)
	ctx = intercept.WithStatefulGuard(ctx, g.s.engine.statefulGuardForTask())
	ctx = intercept.WithStatefulActor(ctx, task.ID, 71)
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID, IntentID: 71})
	tool := g.s.trafficReplayTool()
	call := func(input map[string]any) (string, bool) {
		res, err := tool.Call(ctx, execJSON(t, input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), res.IsError
	}
	baseline := map[string]any{"actor": "alice", "session": "browser-1", "url": srv.URL + "/baseline"}
	approveTarget(t, g, task, tool, func() (string, bool) { return call(baseline) }, host+":"+port)
	if out, isErr := call(baseline); isErr {
		t.Fatalf("approved pre-mutation baseline: %s", out)
	}

	var lastID string
	for repetition := 1; repetition <= 3; repetition++ {
		input := map[string]any{"actor": "alice", "session": "browser-1"}
		if lastID == "" {
			input["method"] = http.MethodPost
			input["url"] = srv.URL + "/transfer"
			input["headers"] = []map[string]string{
				{"name": "Cookie", "value": "session=alice-cookie; preference=compact"},
				{"name": "Content-Type", "value": "application/x-www-form-urlencoded"},
			}
			input["body"] = "amount=7&destination=authorized-lab"
		} else {
			input["base_exchange_id"] = lastID
		}
		out, isErr := call(input)
		if isErr || !strings.Contains(out, `"status":200`) {
			t.Fatalf("authorized replay %d: error=%v out=%q", repetition, isErr, out)
		}
		if lastID = replayResultID(t, out); lastID == "" {
			t.Fatal("replay returned an empty exchange ID")
		}
		if got, want := debits.Load(), int64(repetition); got != want {
			t.Fatalf("debits after replay %d = %d, want %d", repetition, got, want)
		}
	}
	if got := balance.Load(); got != 79 {
		t.Fatalf("balance after three debits = %d, want 79", got)
	}
	_, response, err := store.Get(lastID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(response, "alice debit confirmed; balance=79 debits=3") {
		t.Fatalf("recorded response lacks independently readable impact: %s", response)
	}

	for _, input := range []map[string]any{
		{"base_exchange_id": lastID, "actor": "bob", "session": "browser-1"},
		{"base_exchange_id": lastID, "actor": "alice", "session": "browser-2"},
	} {
		out, isErr := call(input)
		if !isErr || !strings.Contains(out, "not available") {
			t.Fatalf("wrong actor/session control: error=%v out=%q", isErr, out)
		}
	}
	out, isErr := call(map[string]any{
		"actor": "bob", "session": "browser-1", "method": http.MethodPost, "url": srv.URL + "/transfer",
		"headers": []map[string]string{{"name": "Cookie", "value": "session=bob-cookie"}, {"name": "Content-Type", "value": "application/x-www-form-urlencoded"}},
		"body":    "amount=7&destination=authorized-lab",
	})
	if isErr || !strings.Contains(out, `"status":403`) {
		t.Fatalf("unauthenticated debit control: error=%v out=%q", isErr, out)
	}
	if got := debits.Load(); got != 3 {
		t.Fatalf("failed controls changed state: debits=%d, want 3", got)
	}

	finding, err := g.s.evidenceStore().Record(ctx, db.RecordFindingInput{
		TaskID: taskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "TEST_REPLAY",
		Name: "Replay evidence ownership", Severity: "medium", Summary: "controlled replay evidence",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := g.s.toolBindFindingTraffic().Call(ctx, execJSON(t, map[string]any{
		"finding_id": finding.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: lastID}},
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bound.IsError {
		t.Fatalf("owning task could not bind replay evidence: %s", bound.Flatten())
	}
	deleted, err := g.m.DeleteTask(task.ID, DeleteTaskOptions{DeleteTraffic: true, DeleteFindings: true, DeleteAssets: true, DeleteLLMRecords: true})
	if err != nil {
		t.Fatal(err)
	}
	if deleted.TrafficDeleted == 0 {
		t.Fatal("task cleanup did not select replay evidence")
	}
	if _, _, err := store.Get(lastID); err == nil {
		t.Fatal("task cleanup retained authenticated replay evidence")
	}
}
