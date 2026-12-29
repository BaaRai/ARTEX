package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The preview and the task that is finally created must read the same text the
// same way: the form previews one box with headings, while the create call may
// send either that box or the two separate ones.
func TestProgramScopeRequestParsesEitherShape(t *testing.T) {
	oneBox, err := programScopeRequest{Text: "In scope\n- *.example.com\nOut of scope\n- admin.example.com"}.parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	twoBoxes, err := programScopeRequest{InScope: "*.example.com", OutScope: "admin.example.com"}.parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(oneBox.Entries) != len(twoBoxes.Entries) {
		t.Fatalf("one box gave %d entries, two boxes gave %d", len(oneBox.Entries), len(twoBoxes.Entries))
	}
	for i := range oneBox.Entries {
		if oneBox.Entries[i].Kind != twoBoxes.Entries[i].Kind || oneBox.Entries[i].Value != twoBoxes.Entries[i].Value {
			t.Errorf("entry %d differs: %+v vs %+v", i, oneBox.Entries[i], twoBoxes.Entries[i])
		}
	}
}

func TestProgramScopeRequestRejectsUnheadedBox(t *testing.T) {
	if _, err := (programScopeRequest{Text: "example.com"}).parse(); err == nil {
		t.Fatal("want an error for a single box without headings")
	}
}

// Out-of-scope entries are handed to the same rule path as rules typed by hand,
// so the note has to say where the rule came from and keep the line it was read
// from when that differs from the stored pattern.
func TestAppliedProgramScopeBlockRules(t *testing.T) {
	parsed, err := (programScopeRequest{
		InScope:  "*.example.com",
		OutScope: "admin.example.com\n*.thirdparty.example",
	}).parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rules := appliedProgramScope{Name: "Acme", Parsed: parsed}.blockRules()
	if len(rules) != 2 {
		t.Fatalf("got %d block rules, want 2: %+v", len(rules), rules)
	}
	if rules[0].Action != "block" || rules[0].Kind != "exact_domain" || rules[0].Pattern != "admin.example.com" {
		t.Errorf("first rule = %+v", rules[0])
	}
	if !strings.Contains(rules[0].Note, "program scope: Acme") {
		t.Errorf("note = %q, want the program name", rules[0].Note)
	}
	if rules[1].Kind != "domain_suffix" || rules[1].Pattern != "thirdparty.example" {
		t.Errorf("second rule = %+v", rules[1])
	}
	if !strings.Contains(rules[1].Note, "*.thirdparty.example") {
		t.Errorf("note = %q, want the pasted line", rules[1].Note)
	}
}

func TestProgramScopeIssueErrorNamesTheLines(t *testing.T) {
	parsed, err := (programScopeRequest{InScope: "example.com\nnot a host"}).parse()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed.Issues) != 1 {
		t.Fatalf("got %d issues, want 1", len(parsed.Issues))
	}
	message := programScopeIssueError(parsed.Issues).Error()
	if !strings.Contains(message, "line 2") {
		t.Errorf("error = %q, want the failing line number", message)
	}
}

// A one-box request carries its lines in text. Storing the two request fields
// would save empty lists and lose what the operator pasted, so the saved
// program keeps the split halves as typed.
func TestProgramScopeOneBoxKeepsThePastedText(t *testing.T) {
	req := programScopeRequest{Text: "In scope\n- *.example.com\n- api.example.com\nOut of scope\n- admin.example.com\n- admin.example.com"}
	in, out := req.textHalves()
	if !strings.Contains(in, "*.example.com") || !strings.Contains(in, "api.example.com") {
		t.Fatalf("in-scope text lost the pasted lines: %q", in)
	}
	if !strings.Contains(out, "admin.example.com") {
		t.Fatalf("out-of-scope text lost the pasted line: %q", out)
	}
	if strings.Contains(in, "Out of scope") {
		t.Fatalf("the heading must not be stored as an entry: %q", in)
	}
	if got := strings.Count(out, "admin.example.com"); got != 2 {
		t.Fatalf("a duplicate the operator pasted must be kept as typed, got %d copies in %q", got, out)
	}
}

// A row that cannot be applied stops the import: the old code logged it and went
// on to record the full counts, which left a task claiming a scope it does not
// have.
func TestApplyTaskProgramScopeReturnsAnErrorWhenARowFailsPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, assets: d.Assets(), interceptor: intercept.New(d)}
	s := &Server{m: m}
	// A row the scope store refuses. The parser never emits one, so this is the
	// control-flow case: whatever makes a row fail, the import must stop and
	// record nothing.
	parsed := db.ParsedProgramScope{Entries: []db.ProgramScopeEntry{
		{Direction: "in", Kind: "cidr", Value: "not-a-cidr", Line: 1, Raw: "not-a-cidr"},
	}}
	const missingTask = int64(987654321)
	if err := s.applyTaskProgramScope(missingTask, &appliedProgramScope{Name: "Acme", Parsed: parsed}); err == nil {
		t.Fatal("want an error when an in-scope row cannot be applied")
	}
	var recorded int
	if err := d.QueryRow(`SELECT count(*) FROM task_program_scopes WHERE task_id=$1`, missingTask).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != 0 {
		t.Fatalf("a failed import must record nothing, got %d task_program_scopes rows", recorded)
	}
}
