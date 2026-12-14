package db

import (
	"context"
	"math"
	"testing"
	"time"
)

// TestCostLedgerGroupsAndPrices pins the ledger SQL shape: grouping by lane x
// model, the since filter, the LEFT JOIN pricing semantics (profile missing or
// without all four prices -> unpriced row at zero cost, never NaN) and the
// exact EUR math (tokens/1e6 * price per bucket, input minus its cached share).
func TestCostLedgerGroupsAndPrices(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "cost-ledger-test"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name IN ('cl-priced', 'cl-unpriced')`)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model) VALUES ('cl-priced', 'anthropic', 'claude-x'), ('cl-unpriced', 'openai', 'gpt-y')`); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET price_input_per_m=0.30, price_output_per_m=1.20, price_cache_read_per_m=0.006, price_cache_write_per_m=0.375 WHERE name='cl-priced'`); err != nil {
		t.Fatalf("price profile: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(worker, model, profile string, in, out, cr, cw int, ts time.Time) {
		_, err := d.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, input_tokens, output_tokens, cache_read, cache_write, status)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'ok')`,
			ts, worker, model, profile, taskID, in, out, cr, cw)
		if err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	// One old record (outside a since=now window) and one current one for the
	// priced lane; an unpriced lane (profile without prices) and a ghost lane
	// (profile deleted).
	seed("worker", "claude-x", "cl-priced", 2_000_000, 1_000_000, 100_000, 50_000, now.Add(-time.Hour))
	seed("worker", "claude-x", "cl-priced", 1_000_000, 500_000, 0, 0, now)
	seed("planner", "gpt-y", "cl-unpriced", 1_000_000, 1_000_000, 0, 0, now)
	seed("planner", "gpt-z", "cl-ghost", 999_999, 0, 0, 0, now)

	checkRow := func(rows []CostRow, lane, model string, want CostRow) {
		t.Helper()
		found := false
		for _, r := range rows {
			if r.Lane == lane && r.Model == model {
				found = true
				if r.Calls != want.Calls || r.InputTokens != want.InputTokens ||
					r.OutputTokens != want.OutputTokens || r.CacheRead != want.CacheRead || r.CacheWrite != want.CacheWrite ||
					r.Priced != want.Priced || math.Abs(r.EstCostEur-want.EstCostEur) > 1e-9 {
					t.Errorf("row(%s,%s) = %+v, want %+v", lane, model, r, want)
				}
				return
			}
		}
		if !found {
			t.Errorf("row(%s,%s) missing from %+v", lane, model, rows)
		}
	}

	// Since window: the -1h record is excluded, so the worker lane sees one call.
	rows, err := d.CostLedger(context.Background(), taskID, now)
	if err != nil {
		t.Fatalf("CostLedger(since): %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3 (%+v)", len(rows), rows)
	}
	checkRow(rows, "worker", "claude-x", CostRow{Calls: 1, InputTokens: 1_000_000, OutputTokens: 500_000, Priced: true, EstCostEur: 0.30 + 0.60})
	checkRow(rows, "planner", "gpt-y", CostRow{Calls: 1, InputTokens: 1_000_000, OutputTokens: 1_000_000, Priced: false})
	checkRow(rows, "planner", "gpt-z", CostRow{Calls: 1, InputTokens: 999_999, Priced: false})

	// Full history (zero since): the old record joins in; exact multi-bucket math.
	full, err := d.CostLedger(context.Background(), taskID, time.Time{})
	if err != nil {
		t.Fatalf("CostLedger(full): %v", err)
	}
	// input_tokens already includes the 150k cached tokens: only the fresh
	// 2.85M bill at the input price, the cached ones at their own prices.
	wantFull := 2_850_000/1e6*0.30 + 1_500_000/1e6*1.20 + 100_000/1e6*0.006 + 50_000/1e6*0.375
	checkRow(full, "worker", "claude-x", CostRow{Calls: 2, InputTokens: 3_000_000, OutputTokens: 1_500_000, CacheRead: 100_000, CacheWrite: 50_000, Priced: true, EstCostEur: wantFull})

	// Another task is invisible.
	other, err := d.CostLedger(context.Background(), "cost-ledger-other", time.Time{})
	if err != nil {
		t.Fatalf("CostLedger(other): %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("other-task rows = %+v, want none", other)
	}
}

// TestCostLedgerFreshInputPerCall pins the dashboard's fresh-input rule in the
// cost ledger and cell costs: each call's cache is subtracted from that call's
// input only. Call A has 10k fresh input; call B reports more cache read than
// input. Subtracting the group's summed cache would bill 0 fresh input.
func TestCostLedgerFreshInputPerCall(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "987652" // numeric: CellCosts casts it for the findings join
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name='cf-cache'`)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, price_input_per_m, price_output_per_m, price_cache_read_per_m, price_cache_write_per_m)
		VALUES ('cf-cache', 'anthropic', 'claude-c', 1, 1, 0.1, 1)`); err != nil {
		t.Fatalf("seed profile: %v", err)
	}
	for _, c := range []struct{ in, cr int }{{10_000, 0}, {1_000, 50_000}} {
		if _, err := d.Exec(`INSERT INTO llm_records (worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_read, cache_write, status)
			VALUES ('main', 'claude-c', 'cf-cache', $1, 'exp1-main', $2, 0, $3, 0, 'ok')`, taskID, c.in, c.cr); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}
	want := 10_000/1e6*1 + 50_000/1e6*0.1

	rows, err := d.CostLedger(context.Background(), taskID, time.Time{})
	if err != nil {
		t.Fatalf("CostLedger: %v", err)
	}
	if len(rows) != 1 || !rows[0].Priced || math.Abs(rows[0].EstCostEur-want) > 1e-9 {
		t.Errorf("CostLedger = %+v, want one priced row costing %v", rows, want)
	}
	cells, err := d.CellCosts(context.Background(), taskID)
	if err != nil {
		t.Fatalf("CellCosts: %v", err)
	}
	if len(cells) != 1 || cells[0].Cell != "main" || math.Abs(cells[0].EstCostEur-want) > 1e-9 {
		t.Errorf("CellCosts = %+v, want one main cell costing %v", cells, want)
	}
}

// Two profiles on one model with different prices are two price groups in
// SQL; the ledger must still give one line per lane x model (/api/metrics
// turns each line into a series labelled only by lane and model).
func TestCostLedgerOneLinePerLaneModel(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const taskID = "987653"
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name IN ('ol-cheap','ol-dear','ol-free')`)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model, price_input_per_m, price_output_per_m, price_cache_read_per_m, price_cache_write_per_m)
		VALUES ('ol-cheap', 'anthropic', 'claude-m', 1, 1, 1, 1), ('ol-dear', 'anthropic', 'claude-m', 3, 3, 3, 3)`); err != nil {
		t.Fatalf("seed priced profiles: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model) VALUES ('ol-free', 'anthropic', 'claude-m')`); err != nil {
		t.Fatalf("seed unpriced profile: %v", err)
	}
	// Lane a: both priced profiles. Lane b: one priced, one unpriced.
	for _, c := range []struct{ lane, profile string }{{"a", "ol-cheap"}, {"a", "ol-dear"}, {"b", "ol-cheap"}, {"b", "ol-free"}} {
		if _, err := d.Exec(`INSERT INTO llm_records (worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_read, cache_write, status)
			VALUES ($1, 'claude-m', $2, $3, 'exp1-main', 1000000, 0, 0, 0, 'ok')`, c.lane, c.profile, taskID); err != nil {
			t.Fatalf("seed record: %v", err)
		}
	}

	rows, err := d.CostLedger(context.Background(), taskID, time.Time{})
	if err != nil {
		t.Fatalf("CostLedger: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("CostLedger = %+v, want one line per lane x model (2)", rows)
	}
	if a := rows[0]; a.Lane != "a" || a.Calls != 2 || a.InputTokens != 2_000_000 || !a.Priced || math.Abs(a.EstCostEur-4) > 1e-9 {
		t.Errorf("lane a = %+v, want 2 calls, 2M input, priced, 4 EUR", a)
	}
	if b := rows[1]; b.Lane != "b" || b.Calls != 2 || b.Priced || b.EstCostEur != 0 {
		t.Errorf("lane b = %+v, want 2 calls, unpriced at 0 (one call has no price)", b)
	}
}
