package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/detectvalidate"
	"github.com/mkilijanek/artex/intercept"
)

// fakeValidator is a configured validation backend: it charges the run's query budget through BeforeQuery like the
// real one, and answers with a fixed verdict.
type fakeValidator struct {
	calls atomic.Int32
	state string
}

func (f *fakeValidator) Enabled() bool { return true }
func (f *fakeValidator) Validate(_ context.Context, req detectvalidate.Request) detectvalidate.Result {
	f.calls.Add(1)
	if err := req.BeforeQuery("attack"); err != nil {
		return detectvalidate.Result{Err: err}
	}
	hits := 3
	res := detectvalidate.Result{Validation: f.state, Reason: "fake", PositiveHits: hits,
		QueryRanAt: time.Now(), Baselines: []detectvalidate.BaselineResult{{Kind: "baseline_1d"}}}
	res.Queries = []detectvalidate.QueryRecord{{Kind: "attack", Purpose: "count", State: "ok", Hits: &hits}}
	return res
}

func callTool(t *testing.T, s *Server, name string, conv int64, input string) (string, bool) {
	t.Helper()
	for _, tool := range s.detectorTools() {
		if tool.Name() == name {
			res, err := tool.Call(intercept.WithConvID(context.Background(), conv), json.RawMessage(input), nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(res)
			return string(raw), res.IsError
		}
	}
	t.Fatal("no tool", name)
	return "", false
}

// The verdict of a rule is the server's: the model never passes one, a rule is stored with the verdict of the exact
// text that was validated, an unvalidated text is stored as unvalidated, a repeat costs no query, the cap refuses.
func TestDetectorAgentServerAttachesTheVerdict(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	s := h.a.s
	fv := &fakeValidator{state: "validated"}
	s.detectValidator = fv
	pg := s.m.pg
	run, c, _, err := pg.CreateFindingDetection(context.Background(), db.CreateDetectionInput{FindingID: h.a.finding, Path: "agent"})
	if err != nil || c == nil {
		t.Fatal(err)
	}
	if ok, err := pg.StartAgentDetection(context.Background(), run.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	conv := c.ID
	sigma := func(port int) string {
		return strings.ReplaceAll(strings.ReplaceAll(agentSigma, "4444", fmt.Sprint(port)), `\n`, "\n")
	}
	q := func(body string) string {
		raw, _ := json.Marshal(map[string]string{"rule_body": body, "data_source": "network", "technology": ""})
		return string(raw)
	}
	rec := func(body string) string {
		raw, _ := json.Marshal(map[string]any{"stage": "attempt", "data_source": "network", "technology": "", "title": "t", "rule_body": body,
			"covers": "c", "does_not_cover": "d", "validation": "validated", "positive_hits": 99})
		return string(raw)
	}
	out, isErr := callTool(t, s, "run_detection_query", conv, q(sigma(4444)))
	if isErr || !strings.Contains(out, "validated") || fv.calls.Load() != 1 {
		t.Fatalf("query: %v %s", isErr, out)
	}
	used := func() int { r, _ := pg.GetFindingDetection(context.Background(), run.ID); return r.QueriesUsed }
	if used() != 1 {
		t.Fatalf("queries_used %d", used())
	}
	// the same text again: from the stored verdict, no validator call, no charge.
	out, _ = callTool(t, s, "run_detection_query", conv, q(sigma(4444)))
	if fv.calls.Load() != 1 || used() != 1 || !strings.Contains(out, "from_earlier_call") {
		t.Fatalf("repeat: calls=%d used=%d %s", fv.calls.Load(), used(), out)
	}
	// a rule for the validated text carries the server's verdict and counts, whatever the model passed.
	if out, isErr = callTool(t, s, "record_detection_rule", conv, rec(sigma(4444))); isErr {
		t.Fatal(out)
	}
	// a rule for a text never queried is unvalidated, whatever the model claimed.
	if out, isErr = callTool(t, s, "record_detection_rule", conv, rec(sigma(5555))); isErr {
		t.Fatal(out)
	}
	rules := h.rules(run.ID)
	if len(rules) != 2 {
		t.Fatalf("rules: %d", len(rules))
	}
	for _, r := range rules {
		switch {
		case strings.Contains(r.Body, "4444"):
			if r.Validation != "validated" || r.PositiveHits == nil || *r.PositiveHits != 3 {
				t.Errorf("validated rule: %s hits=%v", r.Validation, r.PositiveHits)
			}
		case strings.Contains(r.Body, "5555"):
			if r.Validation != "unvalidated" || r.PositiveHits != nil {
				t.Errorf("never-queried rule: %s hits=%v", r.Validation, r.PositiveHits)
			}
		}
	}
	// the cap is in the database and refuses at 24.
	if _, err := pg.Exec(`UPDATE finding_detections SET queries_used=$2 WHERE id=$1`, run.ID, detectorQueryCap); err != nil {
		t.Fatal(err)
	}
	out, isErr = callTool(t, s, "run_detection_query", conv, q(sigma(6666)))
	if !isErr || !strings.Contains(out, "limit") || used() != detectorQueryCap {
		t.Fatalf("cap: %v %s used=%d", isErr, out, used())
	}
}

// The engine's workers never claim a run of the agent path.
func TestDetectorAgentRunIsNotClaimedByEngineWorkers(t *testing.T) {
	script := &agentScript{steps: func(n int) []llm.ContentBlock {
		if n == 1 {
			return []llm.ContentBlock{toolUse("1", "record_detection_result", `{"summary":"nothing to write"}`)}
		}
		return nil
	}}
	h := agentHarness(t, script)
	h.startWorkers()
	id, _ := startAgentRun(t, h, `{"path":"agent"}`)
	run := waitStatus(t, h, id, "completed", "failed", "stopped")
	if run.Status != "completed" || h.model.count() != 0 {
		t.Fatalf("run %+v, engine model calls %d", run, h.model.count())
	}
}

// A tool bound to the detector under Agent management refuses the start with a 409 that names it, and creates
// nothing; the conversation route answers 409 for the detector's key.
func TestDetectorAgentBoundToolRefusesTheStart(t *testing.T) {
	script := &agentScript{steps: func(int) []llm.ContentBlock { return nil }}
	h := agentHarness(t, script)
	pg := h.a.s.m.pg
	const toolKey = "zz_bound_test_tool"
	if err := pg.UpsertToolForce(toolKey, "bound by a test", json.RawMessage(`{"type":"object"}`), json.RawMessage(`["detector"]`)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, toolKey) })
	w := h.a.post(fmt.Sprintf("/api/exploration/findings/%d/detections", h.a.finding), `{"path":"agent"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), toolKey) {
		t.Fatalf("start with a bound tool: %d %s", w.Code, w.Body)
	}
	var n int
	_ = pg.QueryRow(`SELECT count(*) FROM finding_detections WHERE finding_id=$1`, h.a.finding).Scan(&n)
	if n != 0 {
		t.Errorf("%d runs created by a refused start", n)
	}
	if w := h.a.post("/api/conversations", `{"agent_key":"detector"}`); w.Code != 409 {
		t.Errorf("conversation route: %d %s", w.Code, w.Body)
	}
}
