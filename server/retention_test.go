package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Audit I3/I4: retention is owned by the panel now, not by a session
// automation. PruneOnce must delete exactly the past-due metadata rows,
// decided intercept rows and stale transcripts — and leave fresh/payload/
// pending twins untouched (idempotent policy, second run deletes nothing).
func TestRetentionPruneOnce(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	data := t.TempDir()
	trDir := filepath.Join(data, "transcripts")
	if err := os.MkdirAll(trDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(trDir, "conv-900.jsonl")
	fresh := filepath.Join(trDir, "conv-901.jsonl")
	for _, f := range []string{stale, fresh} {
		if err := os.WriteFile(f, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().AddDate(0, 0, -120)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}

	// llm_records: old metadata-only (prune), old WITH payload (keep), fresh (keep).
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts) VALUES (NOW() - INTERVAL '30 days')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, raw_request) VALUES (NOW() - INTERVAL '30 days', 'payload')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts) VALUES (NOW())`)
	// intercept_pending: old decided (prune), old pending (keep), fresh decided (keep).
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','allowed', NOW() - INTERVAL '60 days')`)
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','pending', NOW() - INTERVAL '60 days')`)
	mustExec(t, ctx, m, `INSERT INTO intercept_pending(tool_name, status, created_at) VALUES ('t','denied', NOW())`)

	t.Setenv("ARTEX_RETENTION_LLM_DAYS", "14")
	t.Setenv("ARTEX_RETENTION_INTERCEPT_DAYS", "30")
	t.Setenv("ARTEX_RETENTION_TRANSCRIPT_DAYS", "90")
	r := newRetention(m.pg, data)

	out, err := r.PruneOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out["llm_records"] != 1 || out["intercept_pending"] != 1 || out["transcripts"] != 1 {
		t.Fatalf("unexpected prune counts: %#v", out)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale transcript survived: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("fresh transcript removed: %v", err)
	}
	var keep int
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FROM llm_records WHERE ts < NOW() - INTERVAL '20 days' AND raw_request IS NOT NULL`).Scan(&keep); err != nil {
		t.Fatal(err)
	}
	if keep != 1 {
		t.Fatalf("old row with payload was pruned (want kept): %d", keep)
	}

	// Second run: idempotent — nothing left to delete.
	out2, err := r.PruneOnce(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if out2["llm_records"] != 0 || out2["intercept_pending"] != 0 || out2["transcripts"] != 0 {
		t.Fatalf("second prune was not a no-op: %#v", out2)
	}
}

func mustExec(t *testing.T, ctx context.Context, m *Manager, q string, args ...any) {
	t.Helper()
	if _, err := m.pg.ExecContext(ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

// Boot semantics: Run prunes once immediately (a host that was down across a
// window converges without waiting an interval) and a zero interval disables
// only the ticker, not the boot pass.
func TestRetentionBootPruneRunsOnceAndStopsOnZeroInterval(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	data := t.TempDir()
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts) VALUES (NOW() - INTERVAL '30 days')`)
	mustExec(t, ctx, m, `INSERT INTO llm_records(ts, raw_request) VALUES (NOW(), 'boot-fresh-marker')`)

	t.Setenv("ARTEX_RETENTION_INTERVAL_HOURS", "0") // ticker off; boot prune stays
	r := newRetention(m.pg, data)
	done := make(chan struct{})
	go func() { r.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run with interval 0 must return after the boot prune")
	}
	var old int
	// Metadata-only scope: the sibling prune test deliberately leaves an
	// old-row-WITH-payload behind (it must survive pruning), and shared-DB
	// residue must not leak into this assertion.
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FROM llm_records WHERE ts < NOW() - INTERVAL '20 days' AND raw_request IS NULL`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if old != 0 {
		t.Fatalf("boot prune deleted nothing (old rows left: %d)", old)
	}
	var fresh int
	if err := m.pg.QueryRowContext(ctx, `SELECT count(*) FROM llm_records WHERE raw_request = 'boot-fresh-marker'`).Scan(&fresh); err != nil {
		t.Fatal(err)
	}
	if fresh != 1 {
		t.Fatalf("boot prune ate the fresh row: %d", fresh)
	}
}

// Onda 13 — the knob parser is the only thing between a typo in the compose
// environment and a silently disabled retention source (or a ticker that never
// fires). Pinned: valid numbers pass through, 0 stays 0 (boot prune, no tick),
// and garbage/negative/blank fall back to the documented default.
func TestEnvRetentionIntKnob(t *testing.T) {
	const key = "ARTEX_RETENTION_INTERVAL_HOURS_TESTKNOB"
	if got := envRetentionInt(key, 24); got != 24 {
		t.Errorf("unset knob = %d, want the default 24", got)
	}
	for _, c := range []struct {
		val  string
		want int
	}{
		{"0", 0}, {"24", 24}, {"720", 720},
		{"-5", 24}, {"abc", 24}, {"", 24}, {" 12 ", 24}, {"12.5", 24},
	} {
		t.Setenv(key, c.val)
		if got := envRetentionInt(key, 24); got != c.want {
			t.Errorf("envRetentionInt(%q) = %d, want %d", c.val, got, c.want)
		}
	}
}
