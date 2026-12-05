package db

import "testing"

// Onda 7 T4 — the money-write ask gate seeds as an ordinary [built-in] rule
// (user can disable/delete it), insert-if-absent by NAME, priority 75: below
// the destructive/exfil denies (80/100) so a DELETE inside a money call still
// denies first, above generic allows. The regex IS MoneyWritePattern — the
// same source of truth that drives egress pacing.
func TestMoneyWriteAskRuleSeeded(t *testing.T) {
	const name = "[built-in] money write"
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// The flag gate would make every run after the first a no-op; clear it so
	// the seed actually executes here.
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v5'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Idempotence: a second run must not duplicate the row.
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}

	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("rows=%d for %q; want exactly 1", n, name)
	}

	var enabled bool
	var priority int
	var action, pattern string
	err = d.QueryRow(`SELECT enabled, priority, action, pattern FROM intercept_rules WHERE name=$1`, name).
		Scan(&enabled, &priority, &action, &pattern)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || priority != 75 || action != "ask" || pattern != MoneyWritePattern {
		t.Errorf("rule = (enabled=%v priority=%d action=%q pattern==MoneyWritePattern:%v); want (true, 75, \"ask\", true)",
			enabled, priority, action, pattern == MoneyWritePattern)
	}

	// Insert-if-absent BY NAME: an operator edit survives the next seed.
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern='operator-edited' WHERE name=$1`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='intercept_default_rules_v5'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		t.Fatalf("seed after edit: %v", err)
	}
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&pattern); err != nil {
		t.Fatal(err)
	}
	if pattern != "operator-edited" {
		t.Errorf("seed overwrote the operator edit: %q", pattern)
	}
	// Restore the canonical pattern so the live dev DB keeps the shipped shape.
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, name, MoneyWritePattern); err != nil {
		t.Fatal(err)
	}
}
