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
