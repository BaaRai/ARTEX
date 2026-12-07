package db

import (
	"fmt"
	"testing"
	"time"
)

// An operator write of a rule that an agent already stored approves the
// existing row instead of duplicating it, and repeating the write is a no-op.
// This is the upsert the assets page "Assign to company" action relies on: the
// operator selects domains the agent discovered and they become approved scope.
func TestAddScopeInputsApprovesAgentRowAndIsIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	cs := d.Companies()

	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("assign-%d.example", stamp)
	id, _, _, _, _, err := cs.CreateCompanyWithScope(fmt.Sprintf("Assign %d", stamp), "", nil, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanupCompany(d, id)

	// The agent adds the domain: coverage only, never approved.
	added, skipped, invalid, verrs, err := cs.AddScopeInputsChecked(
		id, []ScopeInput{{Kind: "domain", Value: host}}, "agent", false)
	if err != nil || added != 1 || skipped != 0 || invalid != 0 || len(verrs) != 0 {
		t.Fatalf("agent add: added=%d skipped=%d invalid=%d errors=%v err=%v", added, skipped, invalid, verrs, err)
	}
	if scopeApprovedForTest(t, d, id, host) {
		t.Fatal("an agent row must not be approved")
	}

	// The operator assigns the same domain: the existing row is approved.
	added, skipped, invalid, verrs, err = cs.AddScopeInputsChecked(
		id, []ScopeInput{{Kind: "domain", Value: host}}, "operator", true)
	if err != nil || added != 1 || skipped != 0 || invalid != 0 || len(verrs) != 0 {
		t.Fatalf("operator add: added=%d skipped=%d invalid=%d errors=%v err=%v", added, skipped, invalid, verrs, err)
	}
	if !scopeApprovedForTest(t, d, id, host) {
		t.Fatal("the operator write must approve the existing row")
	}

	// Repeating the assignment changes nothing and does not error.
	added, skipped, invalid, verrs, err = cs.AddScopeInputsChecked(
		id, []ScopeInput{{Kind: "domain", Value: host}}, "operator", true)
	if err != nil || added != 0 || skipped != 1 || invalid != 0 || len(verrs) != 0 {
		t.Fatalf("repeat: added=%d skipped=%d invalid=%d errors=%v err=%v", added, skipped, invalid, verrs, err)
	}

	// One row, not two: the duplicate is absorbed by the upsert.
	var rows int
	if err := d.QueryRow(
		`SELECT count(*) FROM company_scope WHERE company_id = $1 AND domain = $2`, id, host).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rows=%d want 1", rows)
	}
}

func scopeApprovedForTest(t *testing.T, d *DB, companyID int64, host string) bool {
	t.Helper()
	var approved bool
	if err := d.QueryRow(
		`SELECT approved_by_operator FROM company_scope WHERE company_id = $1 AND domain = $2`,
		companyID, host).Scan(&approved); err != nil {
		t.Fatalf("read approved_by_operator: %v", err)
	}
	return approved
}
