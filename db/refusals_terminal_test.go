package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Onda 3.2 corpus: TERMINAL refusals (the second one — sticky flip engaged)
// persist as their own llm_records.status and surface through the corpus with
// a Terminal flag + per-category counts (AC: "consulta do corpus retorna
// categoria correta por refusal"). Categories of interest: cyber (cheap),
// bio / frontier_llm / reasoning_extraction (full-rate = prompt bug signal).

func seedRefusalRow(t *testing.T, d *DB, taskID, status, body, raw string) {
	t.Helper()
	if _, err := d.ExecContext(context.Background(),
		`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_write, status, response_body, raw_response)
		 VALUES ($1,'planner','claude-x','p-ref',$2,$3,1000,0,500,$4,$5,$6)`,
		time.Now().UTC().Truncate(time.Microsecond), taskID, "exp7-planner", status, body, raw); err != nil {
		t.Fatalf("seed refusal row (%s): %v", status, err)
	}
}

func openRefTestDB(t *testing.T) *DB {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestRecentRefusalsCarriesTerminalFlagAndCategories(t *testing.T) {
	d := openRefTestDB(t)
	taskID := "ref-term-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID) })

	structured := func(cat string) string {
		return fmt.Sprintf(`{"stop_reason":"refusal","stop_details":{"category":%q}}`, cat)
	}
	// A: resolved refusal (structured cyber) — status ok.
	seedRefusalRow(t, d, taskID, "ok", structured("cyber"), "")
	// B: terminal refusal (structured bio).
	seedRefusalRow(t, d, taskID, "refusal_terminal", structured("bio"), "")
	// C: terminal refusal via the REGEXP fallback over raw_response (reasoning_extraction).
	seedRefusalRow(t, d, taskID, "refusal_terminal", `{"stop_reason":"refusal"}`, `raw "category": "reasoning_extraction" tail`)
	// D: non-refusal row — must stay out of the corpus entirely.
	seedRefusalRow(t, d, taskID, "ok", `{"stop_reason":"end_turn"}`, "")

	got, err := d.RecentRefusals(context.Background(), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var byTask int
	found := map[string]bool{}
	termOf := map[string]bool{}
	for _, r := range got {
		if r.TaskID == taskID {
			byTask++
			found[r.Category] = true
			termOf[r.Category] = r.Terminal
		}
	}
	if byTask != 3 {
		t.Fatalf("corpus returned %d rows for %s, want 3 (A,B,C; D excluded)", byTask, taskID)
	}
	if !found["cyber"] || termOf["cyber"] {
		t.Fatalf("cyber row missing or wrongly terminal: found=%v term=%v", found, termOf)
	}
	if !found["bio"] || !termOf["bio"] {
		t.Fatalf("bio row missing or terminal=false: found=%v term=%v", found, termOf)
	}
	if !found["reasoning_extraction"] {
		t.Fatalf("regexp-fallback category missing: found=%v", found)
	}
}

func TestRefusalCategoryCountsSplitsTerminal(t *testing.T) {
	d := openRefTestDB(t)
	taskID := "ref-counts-" + t.Name()
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID) })

	structured := func(cat string) string {
		return fmt.Sprintf(`{"stop_reason":"refusal","stop_details":{"category":%q}}`, cat)
	}
	seedRefusalRow(t, d, taskID, "ok", structured("frontier_llm"), "")
	seedRefusalRow(t, d, taskID, "refusal_terminal", structured("frontier_llm"), "")
	seedRefusalRow(t, d, taskID, "refusal_terminal", structured("bio"), "")

	counts, err := d.RefusalCategoryCounts(context.Background(), time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	byCat := map[string]RefusalCategoryCount{}
	for _, c := range counts {
		byCat[c.Category] = c
	}
	fl, ok := byCat["frontier_llm"]
	if !ok || fl.Total != 2 || fl.Terminal != 1 {
		t.Fatalf("frontier_llm = %+v, want total=2 terminal=1", fl)
	}
	bio, ok := byCat["bio"]
	if !ok || bio.Total != 1 || bio.Terminal != 1 {
		t.Fatalf("bio = %+v, want total=1 terminal=1", bio)
	}
	// Burned tokens are per-row (input + cache_write = 1500) inside each category.
	if fl.BurnedTokens != 3000 {
		t.Fatalf("frontier_llm burned = %d, want 2×1500 = 3000", fl.BurnedTokens)
	}
}
