package sandbox

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

// The egress audit trail must never fail silently: a closed or unwritable file
// has to surface through AuditErr so a supervisor can act on it.

func TestEgressLoggerReportsWriteFailure(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdout bytes.Buffer
	l := NewEgressLogger("task-audit", logFile, &stdout)
	defer l.Close()

	if err := l.AuditErr(); err != nil {
		t.Fatalf("fresh logger reports an audit error: %v", err)
	}
	l.Log(EgressLogEntry{Host: "ok.example", Decision: "allow"})
	if err := l.AuditErr(); err != nil {
		t.Fatalf("healthy write reported an audit error: %v", err)
	}

	// Break the fd the way a full disk or a closed descriptor would.
	l.mu.Lock()
	if err := l.file.Close(); err != nil {
		l.mu.Unlock()
		t.Fatalf("close: %v", err)
	}
	l.mu.Unlock()

	l.Log(EgressLogEntry{Host: "denied.example", Decision: "deny"})
	if err := l.AuditErr(); err == nil {
		t.Fatal("write to a closed audit file did not surface via AuditErr")
	}

	// Cleared returns the failure once and resets so a new one reports again.
	first := l.Cleared()
	if first == nil {
		t.Fatal("Cleared did not return the pending audit error")
	}
	if err := l.AuditErr(); err != nil {
		t.Fatalf("AuditErr after Cleared = %v, want nil", err)
	}

	// A still-broken logger must report the new failure too, not stay quiet.
	l.Log(EgressLogEntry{Host: "denied2.example", Decision: "deny"})
	if err := l.AuditErr(); err == nil {
		t.Fatal("second failure after Cleared was not reported")
	}
}

func TestEgressLoggerUnopenableLogPath(t *testing.T) {
	// A path whose parent is a regular file cannot be created, so OpenFile fails.
	base := t.TempDir()
	blocker := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	l := NewEgressLogger("task-open-fail", filepath.Join(blocker, "egress.jsonl"), &stdout)
	defer l.Close()

	if err := l.AuditErr(); err == nil {
		t.Fatal("logger with an unopenable audit path reported no error (would log stdout only, silently)")
	}
	// It must still write to stdout so the proxy keeps working.
	l.Log(EgressLogEntry{Host: "still.example", Decision: "allow"})
	if stdout.Len() == 0 {
		t.Fatal("logger stopped emitting to stdout after the file failed to open")
	}
}

func TestEgressLoggerDiskFloor(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdout bytes.Buffer
	l := NewEgressLogger("task-floor", logFile, &stdout)
	defer l.Close()

	// A floor far above any real free space must block the write and report it.
	l.AuditMinFreeBytes = ^uint64(0)
	l.Log(EgressLogEntry{Host: "blocked.example", Decision: "deny"})
	if err := l.AuditErr(); err == nil {
		t.Fatal("disk floor did not stop/report the write")
	}
	if fi, err := os.Stat(logFile); err == nil && fi.Size() > 0 {
		t.Fatal("a line was written despite the disk floor")
	}

	// Lowering the floor must recover on the next write.
	l.AuditMinFreeBytes = 0
	l.Log(EgressLogEntry{Host: "recovered.example", Decision: "allow"})
	if err := l.AuditErr(); err != nil {
		t.Fatalf("write after clearing the floor still reports %v", err)
	}
	fi, err := os.Stat(logFile)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Size() == 0 {
		t.Fatal("no line written after the floor was cleared")
	}
}

func TestDiskFreeReportsSpace(t *testing.T) {
	// The temp dir and the package dir share a filesystem in normal runs; ask
	// about the temp dir we can definitely stat.
	free, ok := diskFree(t.TempDir())
	if !ok {
		t.Skip("diskFree unavailable on this platform")
	}
	if free < 1<<20 {
		t.Fatalf("implausible free space: %d bytes — Bavail/Bsize likely mismapped", free)
	}
	if unix.Statfs(t.TempDir(), &unix.Statfs_t{}) != nil {
		t.Skip("statfs unavailable")
	}
}

// Concurrent writers must not race on the recovery flags.
func TestEgressLoggerConcurrentWrites(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdout bytes.Buffer
	l := NewEgressLogger("task-race", logFile, &stdout)
	defer l.Close()

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			l.Log(EgressLogEntry{Host: fmt.Sprintf("h%d.example", n), Decision: "allow"})
			_ = l.AuditErr()
		}(i)
	}
	wg.Wait()
	if err := l.AuditErr(); err != nil {
		t.Fatalf("concurrent writes reported an error: %v", err)
	}
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if c := bytes.Count(data, []byte("\n")); c != 32 {
		t.Fatalf("wrote %d lines, want 32", c)
	}
}
