package db

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestCostLedgerPricesByServedModel pins onda 21 D2: tokens are billed by the
// model that ANSWERED (llm_records.served_model matched against a profile's
// model column), not by the requested profile. The phantom-cost case — opus
// requested, sonnet served — must bill at sonnet rates and group under the
// served label. Unstamped rows keep the old behavior (model match → same
// price either way).
func TestCostLedgerPricesByServedModel(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "cost-served-test"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name IN ('cs-hi', 'cs-lo')`)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, priority) VALUES ('cs-hi', 'anthropic', 'claude-hi', 10), ('cs-lo', 'anthropic', 'claude-lo', 20)`); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET price_input_per_m=15, price_output_per_m=75, price_cache_read_per_m=1.5, price_cache_write_per_m=18.75 WHERE name='cs-hi'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET price_input_per_m=3, price_output_per_m=15, price_cache_read_per_m=0.30, price_cache_write_per_m=3.75 WHERE name='cs-lo'`); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(model, profile string, served any, in, out int) {
		if _, err := d.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, served_model, task_id, input_tokens, output_tokens, status)
			 VALUES ($1,'planner',$2,$3,$4,$5,$6,$7,'ok')`,
			now, model, profile, served, taskID, in, out); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	// Phantom case: opus requested/profile, SONNET served → must bill 3/M + 15/M (EUR).
	seed("claude-hi", "cs-hi", "claude-lo", 2_000_000, 1_000_000) // want 6+15 = 21.00
	// Stamped-equal and unstamped rows keep pricing at the requested profile.
	seed("claude-hi", "cs-hi", nil, 1_000_000, 0) // want 15.00 at claude-hi rates

	rows, err := d.CostLedger(context.Background(), taskID, time.Time{})
	if err != nil {
		t.Fatalf("cost ledger: %v", err)
	}
	var loRow, hiRow *CostRow
	for i := range rows {
		switch rows[i].Model {
		case "claude-lo":
			loRow = &rows[i]
		case "claude-hi":
			hiRow = &rows[i]
		}
	}
	if loRow == nil || !loRow.Priced || math.Abs(loRow.EstCostEur-21.00) > 1e-9 || loRow.Calls != 1 {
		t.Errorf("served=lo row = %+v, want priced 21.00 (sonnet rates on 2M/1M)", loRow)
	}
	if hiRow == nil || !hiRow.Priced || math.Abs(hiRow.EstCostEur-15.00) > 1e-9 || hiRow.Calls != 1 {
		t.Errorf("unstamped row = %+v, want priced 15.00 at requested profile", hiRow)
	}
}

// The profile that made the call prices it: another profile that happens to
// serve the same model (different gateway, different price) must not win on
// priority. A profile whose prices are all 0 is unpriced — the UI writes 0
// for "not priced" — never a confident zero.
func TestCostLedgerPricesByCallingProfile(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "987653" // numeric: CellCosts casts it for the findings join
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name IN ('cp-cheap', 'cp-call', 'cp-zero')`)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, priority) VALUES
		('cp-cheap', 'anthropic', 'claude-z', 1), ('cp-call', 'anthropic', 'claude-z', 50), ('cp-zero', 'openai', 'gpt-z0', 1)`); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	for name, p := range map[string][4]float64{"cp-cheap": {1, 1, 1, 1}, "cp-call": {3, 15, 0.30, 3.75}, "cp-zero": {0, 0, 0, 0}} {
		if _, err := d.Exec(`UPDATE llm_profiles SET price_input_per_m=$2, price_output_per_m=$3, price_cache_read_per_m=$4, price_cache_write_per_m=$5 WHERE name=$1`,
			name, p[0], p[1], p[2], p[3]); err != nil {
			t.Fatalf("price profile %s: %v", name, err)
		}
	}
	seed := func(worker, model, profile string, in, out int) {
		if _, err := d.Exec(`INSERT INTO llm_records (ts, worker, model, profile_name, served_model, task_id, input_tokens, output_tokens, status)
			VALUES (now(),$1,$2,$3,$2,$4,$5,$6,'ok')`, worker, model, profile, taskID, in, out); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	seed("worker", "claude-z", "cp-call", 1_000_000, 1_000_000) // want 3 + 15 = 18 at cp-call rates
	seed("planner", "gpt-z0", "cp-zero", 1_000_000, 1_000_000)  // want unpriced

	rows, err := d.CostLedger(context.Background(), taskID, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		switch r.Lane {
		case "worker":
			if !r.Priced || math.Abs(r.EstCostEur-18) > 1e-9 {
				t.Errorf("worker row = %+v, want priced 18 at the calling profile's rates", r)
			}
		case "planner":
			if r.Priced || r.EstCostEur != 0 {
				t.Errorf("planner row = %+v, want unpriced (all-zero prices)", r)
			}
		}
	}
	if len(rows) != 2 {
		t.Errorf("rows = %+v, want worker + planner", rows)
	}
	cells, err := d.CellCosts(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cells {
		if c.Cell == "worker" && math.Abs(c.EstCostEur-18) > 1e-9 {
			t.Errorf("worker cell = %+v, want 18 at the calling profile's rates", c)
		}
	}
}

// TestServedModelMigrationBackfill pins migration 0041: the backfill pulls the
// wire model out of raw_response SSE frames, defaulting to the requested model
// when no frame carries one.
func TestServedModelMigrationBackfill(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "served-mig-test"
	if _, err := d.Exec(`ALTER TABLE llm_records DROP COLUMN IF EXISTS served_model`); err != nil {
		t.Fatalf("reset column: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID) })
	if _, err := d.Exec(`INSERT INTO llm_records(ts, model, task_id, raw_response) VALUES
		(now(), 'm-req', $1, E'data: {"type":"message_start"}\ndata: {"type":"content_block_delta","message":{"model":"m-wire"}}'),
		(now(), 'm-req', $1, NULL),
		(now(), 'm-req', $1, E'data: {"usage":{"input_tokens":5}}')`, taskID); err != nil {
		t.Fatalf("seed legacy rows: %v", err)
	}
	mig, err := os.ReadFile(filepath.Join("migrations", "0042_llm_records_served_model.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	if _, err := d.Exec(string(mig)); err != nil {
		t.Fatalf("apply migration: %v", err)
	}
	var wire, plain, noFrame string
	if err := d.QueryRow(`SELECT served_model FROM llm_records WHERE task_id=$1 AND raw_response IS NOT NULL AND raw_response LIKE '%m-wire%'`, taskID).Scan(&wire); err != nil {
		t.Fatalf("scan wire row: %v", err)
	}
	if err := d.QueryRow(`SELECT served_model FROM llm_records WHERE task_id=$1 AND raw_response IS NULL`, taskID).Scan(&plain); err != nil {
		t.Fatalf("scan null row: %v", err)
	}
	if err := d.QueryRow(`SELECT served_model FROM llm_records WHERE task_id=$1 AND raw_response IS NOT NULL AND raw_response NOT LIKE '%m-wire%'`, taskID).Scan(&noFrame); err != nil {
		t.Fatalf("scan no-frame row: %v", err)
	}
	if wire != "m-wire" {
		t.Errorf("wire row served_model=%q, want m-wire", wire)
	}
	if plain != "m-req" || noFrame != "m-req" {
		t.Errorf("fallback rows served_model=%q/%q, want m-req (requested model)", plain, noFrame)
	}
}
