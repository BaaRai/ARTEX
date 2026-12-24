package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecurityAuditWritesJSONL(t *testing.T) {
	dir := t.TempDir()
	a := NewSecurityAudit(filepath.Join(dir, "security-events.jsonl"))
	a.Log(SecurityEvent{Type: "exec", Actor: "runner", TaskID: "t1", Action: "exec", Outcome: "success"})
	a.Log(SecurityEvent{Type: "auth", Actor: "anonymous", Action: "authenticate", Outcome: "denied"})

	raw, err := os.ReadFile(filepath.Join(dir, "security-events.jsonl"))
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 events, got %d", len(lines))
	}
	var e SecurityEvent
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatalf("event 0 not JSON: %v", err)
	}
	if e.TS == "" || e.Type != "exec" || e.TaskID != "t1" || e.Outcome != "success" {
		t.Fatalf("bad event: %+v", e)
	}
}

func TestSecurityAuditNilAndEmptyPath(t *testing.T) {
	var nilAudit *SecurityAudit
	nilAudit.Log(SecurityEvent{Type: "exec"}) // must not panic

	a := NewSecurityAudit("")
	a.Log(SecurityEvent{Type: "exec"}) // no file, must not panic
}

func TestNewAuditCorrelationIDUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := newAuditCorrelationID()
		if len(id) != 16 {
			t.Fatalf("correlation id %q has wrong length", id)
		}
		if seen[id] {
			t.Fatalf("duplicate correlation id %q", id)
		}
		seen[id] = true
	}
}
