package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Onda 21 XBOW — health signals unificado. The pure tests (store + signal helpers)
// need no database; the endpoint tests use the gateServer harness and skip without
// a DSN, matching the rest of the suite.

func TestHealthStorePutGetPrune(t *testing.T) {
	h := newHealthStore()
	if _, ok := h.get("1"); ok {
		t.Fatal("empty store returned a hit")
	}
	th := &TaskHealth{TaskID: "1"}
	h.put("1", th)
	h.put("2", &TaskHealth{TaskID: "2"})
	got, ok := h.get("1")
	if !ok || got != th {
		t.Fatalf("get after put = %v ok=%v", got, ok)
	}
	h.prune(map[string]bool{"2": true})
	if _, ok := h.get("1"); ok {
		t.Fatal("prune kept a dropped task")
	}
	if _, ok := h.get("2"); !ok {
		t.Fatal("prune dropped a kept task")
	}
}

func TestAccountLockedSignal(t *testing.T) {
	if s := accountLockedSignal(0); s.State != healthOK || s.Count != 0 {
		t.Fatalf("n429=0 → %+v", s)
	}
	s := accountLockedSignal(5)
	if s.State != healthWarn || s.Count != 5 {
		t.Fatalf("n429=5 → %+v", s)
	}
}

func TestSiteUnavailableSignal(t *testing.T) {
	if s := siteUnavailableSignal(0); s.State != healthOK {
		t.Fatalf("n503=0 → %+v", s)
	}
	s := siteUnavailableSignal(3)
	if s.State != healthWarn || s.Count != 3 {
		t.Fatalf("n503=3 → %+v", s)
	}
}

func TestSignalWafNoGuard(t *testing.T) {
	// A task with no guard degrades to unknown instead of panicking or faking ok.
	if s := signalWaf(&Task{}); s.State != healthUnknown {
		t.Fatalf("nil guard → %+v", s)
	}
}

func TestTaskHealthEndpoint(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})

	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/health", "")
	if code != 200 {
		t.Fatalf("health → %d (%v)", code, body)
	}
	// All five signals present with a valid state.
	for _, key := range []string{"target_unhealthy", "account_locked", "captcha_blocked", "waf_blocked", "site_unavailable"} {
		sig, ok := body[key].(map[string]any)
		if !ok {
			t.Fatalf("signal %q missing from %v", key, body)
		}
		state, _ := sig["state"].(string)
		switch state {
		case healthOK, healthWarn, healthBlocked, healthUnknown:
		default:
			t.Fatalf("signal %q state = %q", key, state)
		}
	}
	// A fresh task: no pending target approval, nothing blocked.
	if tu := body["target_unhealthy"].(map[string]any); tu["state"] != healthOK {
		t.Fatalf("fresh task target_unhealthy = %v", tu)
	}
	if waf := body["waf_blocked"].(map[string]any); waf["state"] != healthOK {
		t.Fatalf("fresh task waf_blocked = %v", waf)
	}
}

func TestTaskHealthTargetUnhealthyBlocked(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	// Seed a pending target-approval request — the target gate's own discriminator
	// (decision_source='target' + target_key NOT NULL, schema.sql partial index).
	if _, err := g.m.pg.Exec(`INSERT INTO intercept_pending(task_id, agent_name, tool_name, tool_input, status, reason, decision_source, target_key) VALUES ($1,'planner','target_fingerprint','{}','pending','','target','bet065.bet:443')`, task.ID); err != nil {
		t.Fatal(err)
	}
	code, body := g.do(t, "GET", "/api/tasks/"+task.ID+"/health", "")
	if code != 200 {
		t.Fatalf("health → %d", code)
	}
	tu, ok := body["target_unhealthy"].(map[string]any)
	if !ok {
		t.Fatalf("target_unhealthy missing: %v", body)
	}
	if tu["state"] != healthBlocked {
		t.Fatalf("pending target request → target_unhealthy = %v", tu)
	}
	if n, _ := tu["count"].(float64); n != 1 {
		t.Fatalf("count = %v", tu["count"])
	}
}

func TestTaskHealthNotFound(t *testing.T) {
	g := newGateServer(t)
	if code, _ := g.do(t, "GET", "/api/tasks/999999/health", ""); code != 404 {
		t.Fatalf("unknown task → %d", code)
	}
}
