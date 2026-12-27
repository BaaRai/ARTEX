package db

import (
	"errors"
	"testing"
)

// An import picks the company by a name chosen elsewhere. It may create a company and extend
// what it created, but must not touch a company of an operator.
func TestImportCompanyLeavesOperatorCompaniesAlone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cs := d.Companies()

	rules := func(name string) (*Company, int) {
		t.Helper()
		c, err := cs.GetCompanyByName(name)
		if err != nil || c == nil {
			t.Fatalf("company %q = %v err = %v", name, c, err)
		}
		scope, err := cs.GetScope(c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return c, len(scope)
	}
	refused := func(when, name string, want int) {
		t.Helper()
		_, err := cs.ImportCompany(name, []string{"c.example"}, "import:x")
		if _, n := rules(name); !errors.Is(err, ErrCompanyNotImported) || n != want {
			t.Fatalf("%s: err = %v rules = %d, want a refusal and %d rules", when, err, n, want)
		}
	}

	const name = "imported scope test"
	if _, err := cs.ImportCompany(name, []string{"a.example"}, "import:x"); err != nil {
		t.Fatal(err)
	}
	c, n := rules(name)
	t.Cleanup(func() { cleanupCompany(d, c.ID) })
	if n != 1 {
		t.Fatalf("first import: rules = %d, want 1", n)
	}
	problems, err := cs.ImportCompany(name, []string{"a.example", "b.example", "1.2.3.4/99"}, "import:x")
	if _, n := rules(name); err != nil || len(problems) != 1 || n != 2 {
		t.Fatalf("second import: problems = %v err = %v rules = %d", problems, err, n)
	}
	var approved int
	if err := d.QueryRow(`SELECT count(*) FROM company_scope WHERE company_id=$1 AND approved_by_operator`, c.ID).Scan(&approved); err != nil || approved != 0 {
		t.Fatalf("approved = %d err = %v, want none", approved, err)
	}

	// The same name from another origin is another company.
	if _, err := cs.ImportCompany(name, []string{"c.example"}, "import:y"); !errors.Is(err, ErrCompanyNotImported) {
		t.Fatalf("import from another origin: err = %v, want a refusal", err)
	}
	if _, n := rules(name); n != 2 {
		t.Fatalf("import from another origin: rules = %d, want 2", n)
	}

	// Adding a rule that was imported approves it but keeps its reason.
	if added, _, _, problems := cs.AddScope(c.ID, []string{"a.example"}, "mine", true); added != 1 {
		t.Fatalf("approve: added = %d problems = %v", added, problems)
	}
	refused("an approved rule", name, 2)
	if _, _, problems := cs.UpdateScope(c.ID, []string{"a.example"}, "mine", true); len(problems) != 0 {
		t.Fatal(problems)
	}
	refused("rules of the operator", name, 1)

	id, err := cs.UpsertByName("Empty Import Test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupCompany(d, id) })
	refused("no rules yet", "EMPTY IMPORT TEST", 0)
	if c, _ := rules("Empty Import Test"); c.Name != "Empty Import Test" {
		t.Fatalf("the import renamed the company to %q", c.Name)
	}
}

// An empty company could not be told from one of an operator, so later imports would refuse it.
func TestImportCompanyNeedsAValidRule(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	cs := d.Companies()

	const name = "import without rules test"
	for _, lines := range [][]string{nil, {"1.2.3.4/99"}} {
		problems, err := cs.ImportCompany(name, lines, "import:x")
		if !errors.Is(err, ErrImportWithoutScope) || len(problems) != len(lines) {
			t.Fatalf("import of %v: problems = %v err = %v", lines, problems, err)
		}
		if c, err := cs.GetCompanyByName(name); err != nil || c != nil {
			t.Fatalf("import of %v: company = %v err = %v, want none", lines, c, err)
		}
	}
	if _, err := cs.ImportCompany(name, []string{"a.example"}, "import:x"); err != nil {
		t.Fatalf("import after the targets were corrected: %v", err)
	}
	c, err := cs.GetCompanyByName(name)
	if err != nil || c == nil {
		t.Fatalf("company = %v err = %v", c, err)
	}
	cleanupCompany(d, c.ID)
}
