package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestReadNewEgressLogIsIncrementalAndKeepsPartialTail(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(taskDir, "egress.jsonl")
	old := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:00:00Z", Host: "old.example", Port: 80, Protocol: "http", Decision: "error"}
	raw, _ := json.Marshal(old)
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	cur := &egressAuditCursor{}
	if got, err := readNewEgressLog(dir, "7", cur); err != nil || len(got) != 0 {
		t.Fatalf("first read = %v, %v; want no historical entries", got, err)
	}

	e1 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:32Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	e2 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:33Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	e3 := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-19T14:56:34Z", Host: "10.0.0.5", Port: 43300, Protocol: "capture-https-connect", Decision: "error"}
	blob, _ := json.Marshal(e1)
	blob = append(blob, '\n')
	b2, _ := json.Marshal(e2)
	blob = append(blob, b2...)
	blob = append(blob, '\n')
	b3, _ := json.Marshal(e3)
	partial := b3[:len(b3)/2]
	blob = append(blob, partial...)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(blob); err != nil {
		t.Fatal(err)
	}
	f.Close()

	got, err := readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 2 || got[0].TS != e1.TS || got[1].TS != e2.TS {
		t.Fatalf("incremental read = %+v, err=%v; want first two complete entries", got, err)
	}
	if got, err := readNewEgressLog(dir, "7", cur); err != nil || len(got) != 0 {
		t.Fatalf("partial line was consumed early: %+v, err=%v", got, err)
	}
	f, err = os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(b3[len(b3)/2:], '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	got, err = readNewEgressLog(dir, "7", cur)
	if err != nil || len(got) != 1 || got[0].TS != e3.TS {
		t.Fatalf("completed partial line = %+v, err=%v", got, err)
	}
}

func TestReadNewEgressLogRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	taskDir := filepath.Join(dir, "egress-audit", "7")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "outside.jsonl")
	if err := os.WriteFile(victim, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(taskDir, "egress.jsonl")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := readNewEgressLog(dir, "7", &egressAuditCursor{}); err == nil {
		t.Fatal("symlinked egress audit was followed")
	}
}
