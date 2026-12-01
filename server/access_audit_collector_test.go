package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

func TestDockerAuditCollectsWithCaptureOffAndResumes(t *testing.T) {
	root := t.TempDir()
	for _, id := range []string{"task-a", "task-b"} {
		spool, err := sandbox.OpenAuditSpool(filepath.Join(root, id), id, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		spool.Record(accessaudit.Event{URL: "https://example.com/" + id + "?token=hidden", Method: "GET", Outcome: "response_headers", Status: 204, Identity: accessaudit.Identity{TaskID: "forged"}})
		spool.Close()
	}
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{AuditRoot: root})
	runner, err := sandbox.NewRunnerServer("fixture-token", "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	remote := httptest.NewServer(runner.Handler())
	defer remote.Close()
	client := sandbox.NewClient(remote.URL, "fixture-token")
	store, err := accessaudit.Open(filepath.Join(t.TempDir(), "audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// No traffic recorder is installed: full capture is disabled throughout.
	collector := &dockerAuditCollector{store: store, runner: client}
	if err := collector.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	collector = &dockerAuditCollector{store: store, runner: client}
	if err := collector.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	previous := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	defer agent.SetSandboxExecutor(previous)
	s := &Server{m: &Manager{audit: store}, auditCollector: collector}
	w := httptest.NewRecorder()
	s.getAccessAudit(w, httptest.NewRequest("GET", "/api/access-audit?url=task-a&task=task-a&source=docker_egress", nil))
	var result struct {
		Events    []accessaudit.Event `json:"events"`
		Coverage  string              `json:"shell_coverage"`
		Collector struct {
			State string `json:"state"`
		} `json:"docker_collector"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Events) != 1 || result.Coverage != "docker_proxy" || result.Collector.State != "collecting" {
		t.Fatal(w.Code, w.Body)
	}
	if e := result.Events[0]; e.TaskID != "task-a" || e.Agent != "" || e.RunID != "" || e.URL != "https://example.com/task-a" {
		t.Fatal(e)
	}
	remote.Close()
	if collector.sync(t.Context()) == nil || collector.health()["state"] != "unavailable" {
		t.Fatal("collector outage hidden")
	}
}

func TestDockerAuditCollectorStartsInRequiredMode(t *testing.T) {
	store, err := accessaudit.Open(filepath.Join(t.TempDir(), "audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{ctx: ctx, m: &Manager{audit: store}, sandboxMode: sandbox.ModeRequired, sandboxClient: sandbox.NewClient("http://127.0.0.1:1", "fixture")}
	s.startDockerAuditCollector()
	if s.auditCollector == nil {
		t.Fatal("default Docker mode has no collector")
	}
	cancel()
	// Joining an active collection keeps the Store alive until that call finishes.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if s.auditCollector.health()["state"] != "starting" {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("collector did not react to cancellation")
}
