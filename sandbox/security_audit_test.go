package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSecurityAuditWritesJSONL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security-events.jsonl")
	a := NewSecurityAudit(path, 0, 0)
	a.Log(SecurityEvent{Type: "exec", Actor: "runner", TaskID: "t1", Action: "exec", Outcome: "success"})
	a.Log(SecurityEvent{Type: "auth", Actor: "anonymous", Action: "authenticate", Outcome: "denied"})

	raw, err := os.ReadFile(path)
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
	if e.Hash == "" || e.PrevHash != "" {
		t.Fatalf("genesis event should have hash and empty prev_hash: %+v", e)
	}
	var e2 SecurityEvent
	if err := json.Unmarshal([]byte(lines[1]), &e2); err != nil {
		t.Fatalf("event 1 not JSON: %v", err)
	}
	if e2.PrevHash != e.Hash {
		t.Fatalf("chain broken: prev=%q want %q", e2.PrevHash, e.Hash)
	}
}

func TestSecurityAuditConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security-events.jsonl")
	a := NewSecurityAudit(path, 0, 0)
	const n = 200
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for j := 0; j < n/8; j++ {
				a.Log(SecurityEvent{Type: "exec", Actor: "runner", TaskID: "t", Action: "exec", Outcome: "success", Detail: strings.Repeat("x", 64)})
				_ = base
			}
		}(i)
	}
	wg.Wait()

	records, broken, err := VerifyAuditChain(path)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if broken != 0 {
		t.Fatalf("chain broken at line %d", broken)
	}
	if records != n {
		t.Fatalf("want %d records, got %d", n, records)
	}
	// Every line must be complete JSON — no interleaved bytes.
	raw, _ := os.ReadFile(path)
	for i, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e SecurityEvent
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatalf("line %d malformed: %v", i+1, err)
		}
	}
}

func TestSecurityAuditRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security-events.jsonl")
	a := NewSecurityAudit(path, 2048, 3)
	for i := 0; i < 100; i++ {
		a.Log(SecurityEvent{Type: "exec", Actor: "runner", Action: "exec", Outcome: "success", Detail: strings.Repeat("y", 100)})
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("current generation missing: %v", err)
	}
	// keep=3 => generations .1 through .3 retained, .4 pruned.
	for g := 1; g <= 3; g++ {
		if _, err := os.Stat(rotationPath(path, g)); err != nil {
			t.Fatalf("expected generation %d: %v", g, err)
		}
	}
	if _, err := os.Stat(rotationPath(path, 4)); !os.IsNotExist(err) {
		t.Fatalf("generation 4 should be pruned")
	}
	records, broken, err := VerifyAuditChain(path)
	if err != nil || broken != 0 || records == 0 {
		t.Fatalf("post-rotation chain invalid: records=%d broken=%d err=%v", records, broken, err)
	}
	// First record of the new file carries the previous generation's last hash.
	raw, _ := os.ReadFile(path)
	first, _, _ := strings.Cut(string(raw), "\n")
	var e SecurityEvent
	if err := json.Unmarshal([]byte(first), &e); err != nil {
		t.Fatal(err)
	}
	if e.PrevHash == "" {
		t.Fatal("expected carried-over prev_hash after rotation")
	}
}

func TestSecurityAuditDegraded(t *testing.T) {
	dir := t.TempDir()
	// Path inside a regular file => MkdirAll/OpenFile always fails.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(blocker, "security-events.jsonl")
	a := NewSecurityAudit(path, 0, 0)
	a.Log(SecurityEvent{Type: "exec", Actor: "runner", Action: "exec", Outcome: "success"})
	deg, fails := a.AuditStatus()
	if !deg || fails == 0 {
		t.Fatalf("expected degraded status, got deg=%v fails=%d", deg, fails)
	}
	// The operation must not fail: Log returns void and the process lives.
}

func TestSecurityAuditNilAndEmptyPath(t *testing.T) {
	var nilAudit *SecurityAudit
	nilAudit.Log(SecurityEvent{Type: "exec"}) // must not panic

	a := NewSecurityAudit("", 0, 0)
	a.Log(SecurityEvent{Type: "exec"}) // no file, must not panic
	deg, fails := a.AuditStatus()
	if deg || fails != 0 {
		t.Fatalf("disabled sink should not degrade: deg=%v fails=%d", deg, fails)
	}
}

func TestVerifyAuditChainDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security-events.jsonl")
	a := NewSecurityAudit(path, 0, 0)
	for i := 0; i < 3; i++ {
		a.Log(SecurityEvent{Type: "exec", Actor: "runner", Action: "exec", Outcome: "success"})
	}
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	// Tamper with line 2's outcome without fixing hashes.
	var e SecurityEvent
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil {
		t.Fatal(err)
	}
	e.Outcome = "denied"
	bad, _ := json.Marshal(e)
	lines[1] = string(bad)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, broken, err := VerifyAuditChain(path); err == nil || broken != 2 {
		t.Fatalf("expected detection at line 2, got broken=%d err=%v", broken, err)
	}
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
