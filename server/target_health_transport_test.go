package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func TestTargetHealthEgressAuditFeedsTransportHealth(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{dir: dir, tasks: map[string]*Task{"7": {ID: "7"}}}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	l.scanEgressAudit() // initialise the cursor at the current end

	healthy := traffic.Observed{
		ID: "1700000000-0701", TaskID: "7", Method: "GET",
		URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login", Status: 200,
		RespHeader: map[string][]string{"Content-Type": {"text/html"}},
	}
	l.observed(healthy)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 5; i++ {
		entry := sandbox.EgressLogEntry{
			TaskID: "7", TS: now.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			Host: "10.0.0.5", Port: 43300, ResolvedIP: "10.0.0.5",
			Protocol: "capture-https-connect", Decision: "error",
		}
		raw, _ := json.Marshal(entry)
		if _, err := f.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	l.scanEgressAudit()
	l.wait()

	deadline := time.Now().Add(2 * time.Second)
	for {
		if msg, ok := e.drainWarn(42); ok {
			for _, want := range []string{"[Target health]", "10.0.0.5:43300", "5 transport failures", "30s", "HTTP 502"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("target health warning %q missing %q", msg, want)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("egress audit errors emitted no transport health warning")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTargetHealthEscalationCallsUnreachableHandler(t *testing.T) {
	e := NewEngine(nil)
	e.registerWorkForTask("7", 42, func(error) {})
	m := &Manager{}
	m.engine.Store(e)
	l := newStagnationLink(m, traffic.NewStagnationTracker(1000))
	t.Cleanup(l.stop)
	unreachable := make(chan traffic.TargetHealthEvent, 1)
	l.setUnreachableHandler(func(ev traffic.TargetHealthEvent) { unreachable <- ev })

	base := time.Unix(1_700_000_000, 0)
	l.observed(traffic.Observed{
		ID: "1700000000-0710", TaskID: "7", Method: "GET",
		URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login", Status: 200,
		RespHeader: map[string][]string{"Content-Type": {"text/html"}},
	})
	for i := 0; i < 5; i++ {
		l.observedTransport(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", 720+i), TaskID: "7", Method: "GET",
			URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login",
			Status: 502, Transport: true, Source: "proxy", At: base.Add(time.Duration(i) * time.Second),
		})
	}
	l.wait()
	if _, ok := e.drainWarn(42); !ok {
		t.Fatal("expected first transport warning")
	}
	for i := 0; i < 10; i++ {
		l.observedTransport(traffic.Observed{
			ID: fmt.Sprintf("1700000000-%04d", 740+i), TaskID: "7", Method: "GET",
			URL: "https://10.0.0.5:43300/login", Host: "10.0.0.5:43300", Template: "/login",
			Status: 502, Transport: true, Source: "proxy", At: base.Add(time.Duration(10+i) * time.Second),
		})
	}
	l.wait()
	select {
	case ev := <-unreachable:
		if !ev.Unreachable || !ev.Transport || ev.Host != "10.0.0.5:43300" || ev.TaskID != "7" {
			t.Fatalf("unreachable event = %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("escalation did not call the unreachable handler")
	}
}
