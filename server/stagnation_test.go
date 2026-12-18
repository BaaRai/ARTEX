package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func TestStagnationWarningIsDrainedInPreToolUse(t *testing.T) {
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	e.WarnTask("7", "Endpoint GET /api repeated the same response structure 25 times (warning tier 25, archived exchange 1700000000-0001).")
	h := steerHooks{warn: func() (string, bool) { return e.drainWarn(42) }}
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.HasPrefix(msg, "[Stagnation detector] ") || !strings.Contains(msg, "warning tier 25") {
		t.Fatalf("PreToolUse = blocked=%v msg=%q", blocked, msg)
	}
	if blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatal("warning drained twice")
	}
	e.detachWork(42)
	e.WarnTask("7", "late")
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("warning queued for finished work: %q", msg)
	}
}

func TestStagnationObserverWarnsAtTierAndHonorsOracleChange(t *testing.T) {
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(25))
	t.Cleanup(l.stop)
	obs := traffic.Observed{
		ID: "1700000000-0001", TaskID: "7", Method: "GET",
		URL: "http://app.example.test/api", Host: "app.example.test", Template: "/api", Status: 404,
		RespHeader: http.Header{"Content-Type": []string{"application/json"}},
		RespBody:   []byte(`{"error":"not found"}`),
	}
	for i := 0; i < 25; i++ {
		l.observed(obs)
	}
	l.wait()
	var msg string
	deadline := time.Now().Add(2 * time.Second)
	for {
		if m, ok := e.drainWarn(42); ok {
			msg = m
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stagnation observer emitted no warning at tier 25")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(msg, "warning tier 25") || !strings.Contains(msg, "archived exchange 1700000000-0001") {
		t.Fatalf("warning text = %q", msg)
	}

	// A 200 response whose scalar field changes is an oracle, not stagnation.
	ok := traffic.Observed{
		ID: "1700000000-0002", TaskID: "7", Method: "GET",
		URL: "http://app.example.test/count", Host: "app.example.test", Template: "/count", Status: 200,
		RespHeader: http.Header{"Content-Type": []string{"application/json"}},
	}
	for i := 2; i <= 40; i++ {
		ok.ID = fmt.Sprintf("1700000000-%04d", i)
		ok.RespBody = []byte(fmt.Sprintf(`{"count":%d}`, i))
		l.observed(ok)
	}
	l.wait()
	if msg, ok := e.drainWarn(42); ok {
		t.Fatalf("changing 200 values raised a warning: %q", msg)
	}
}
