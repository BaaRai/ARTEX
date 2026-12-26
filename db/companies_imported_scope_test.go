package db

import (
	"errors"
	"testing"
)

// Rules imported from another inventory must not join the rules of an operator: saving a
// company approves all of its rules.
func TestAddImportedScopeLeavesOperatorRulesAlone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cs := d.Companies()
	id, err := cs.UpsertByName("imported scope test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, id) })

	count := func() int {
		t.Helper()
		scope, err := cs.GetScope(id)
		if err != nil {
			t.Fatal(err)
		}
		return len(scope)
	}
	if _, err := cs.AddImportedScope(id, []string{"a.example"}, "import:x"); err != nil || count() != 1 {
		t.Fatalf("first import: err = %v rules = %d", err, count())
	}
	if problems, err := cs.AddImportedScope(id, []string{"a.example", "b.example", "1.2.3.4/99"}, "import:x"); err != nil || len(problems) != 1 || count() != 2 {
		t.Fatalf("second import: problems = %v err = %v rules = %d", problems, err, count())
	}
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1 AND approved_by_operator`, id).Scan(&approved); err != nil || approved != 0 {
		t.Fatalf("approved = %d err = %v, want none", approved, err)
	}

	// Adding a rule that was imported approves it but keeps its reason.
	if added, _, _, problems := cs.AddScope(id, []string{"a.example"}, "mine", true); added != 1 {
		t.Fatalf("approve: added = %d problems = %v", added, problems)
	}
	if _, err := cs.AddImportedScope(id, []string{"c.example"}, "import:x"); !errors.Is(err, ErrCompanyScopeForeign) || count() != 2 {
		t.Fatalf("import into an approved scope: err = %v rules = %d", err, count())
	}

	if _, _, problems := cs.UpdateScope(id, []string{"a.example"}, "mine", true); len(problems) != 0 {
		t.Fatal(problems)
	}
	if _, err := cs.AddImportedScope(id, []string{"c.example"}, "import:x"); !errors.Is(err, ErrCompanyScopeForeign) || count() != 1 {
		t.Fatalf("import into the scope of an operator: err = %v rules = %d", err, count())
	}
}
