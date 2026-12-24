package server

import (
	"strings"
	"testing"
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
