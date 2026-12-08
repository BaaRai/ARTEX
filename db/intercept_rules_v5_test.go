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
	if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', 'money_write_rule_seeded')`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltInMoneyRule(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Idempotence: a second run must not duplicate the row.
	if err := d.seedBuiltInMoneyRule(); err != nil {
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
	if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', 'money_write_rule_seeded')`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltInMoneyRule(); err != nil {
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

// Onda 13 — the money vocabulary grew (broker/exchange + miner/wallet words and
// optional plurals), but the v5 seed inserts BY NAME only and is gated by a
// setting. A live panel would therefore keep asking on the pattern it was seeded
// with while egress pacing (which reads the Go const) already used the new one.
// The boot sync closes that gap without stealing a hand-edited rule.
func TestMoneyWriteRuleBootSync(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	// Make sure the built-in row exists to be synced.
	if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v5', 'money_write_rule_seeded', $1)`, moneyPatternStampKey); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltInMoneyRule(); err != nil {
		t.Fatalf("seed: %v", err)
	}

	setRow := func(pattern, message string) {
		t.Helper()
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2, message=$3 WHERE name=$1`,
			MoneyWriteRuleName, pattern, message); err != nil {
			t.Fatal(err)
		}
	}
	readRow := func() (string, string) {
		t.Helper()
		var p, m string
		if err := d.QueryRow(`SELECT pattern, message FROM intercept_rules WHERE name=$1`, MoneyWriteRuleName).Scan(&p, &m); err != nil {
			t.Fatal(err)
		}
		return p, m
	}

	// (a) Shipped-but-stale row (pre-stamp deployment): refreshed, message too.
	setRow(MoneyWritePattern+"|ZZZnevermatches", "stale vocabulary")
	if err := d.syncBuiltInMoneyRule(); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if p, m := readRow(); p != MoneyWritePattern || m != MoneyWriteRuleMessage {
		t.Errorf("stale row not refreshed: pattern==current:%v message==shipped:%v", p == MoneyWritePattern, m == MoneyWriteRuleMessage)
	}
	if v, _, _ := d.GetSetting(moneyPatternStampKey); v != MoneyWriteFingerprint() {
		t.Errorf("stamp = %q, want the current fingerprint", v)
	}

	// (b) Idempotence: syncing an up-to-date row is a no-op.
	before, beforeMsg := readRow()
	if err := d.syncBuiltInMoneyRule(); err != nil {
		t.Fatalf("re-sync: %v", err)
	}
	if p, m := readRow(); p != before || m != beforeMsg {
		t.Error("re-sync changed the row")
	}

	// (c) Operator-owned pattern wins: the stamp says "we shipped X" and the row
	// carries something else, so the edit is newer than the ship.
	setRow("operator-edited", "my own vocabulary")
	if err := d.SetSetting(moneyPatternStampKey, MoneyWriteFingerprint()); err != nil {
		t.Fatal(err)
	}
	if err := d.syncBuiltInMoneyRule(); err != nil {
		t.Fatalf("sync after edit: %v", err)
	}
	if p, m := readRow(); p != "operator-edited" || m != "my own vocabulary" {
		t.Errorf("sync stole the operator edit: pattern=%q message=%q", p, m)
	}

	// (d) A deleted rule stays deleted (the v5 gate owns resurrection).
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, MoneyWriteRuleName); err != nil {
		t.Fatal(err)
	}
	if err := d.syncBuiltInMoneyRule(); err != nil {
		t.Fatalf("sync with no row: %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, MoneyWriteRuleName).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("sync resurrected a deleted rule (%d rows)", n)
	}

	// Leave the live dev DB with the shipped shape.
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, moneyPatternStampKey); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltInMoneyRule(); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	if err := d.syncBuiltInMoneyRule(); err != nil {
		t.Fatalf("final sync: %v", err)
	}
}
