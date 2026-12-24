package db

import (
	"strings"
	"testing"
)

// The seeded library is fixed content: every template must carry the shape
// #2086 promises (scope placeholder, success criteria, limits/stop
// conditions, evidence expectations) and pass the same validation as a
// user-created template.
func TestBuiltinObjectiveTemplatesShape(t *testing.T) {
	if len(builtinObjectiveTemplates) != 8 {
		t.Fatalf("want 8 built-in objective templates, got %d", len(builtinObjectiveTemplates))
	}
	seen := map[string]bool{}
	for _, tmpl := range builtinObjectiveTemplates {
		if _, _, err := normalizeTaskTemplateInput(TaskTemplateInput{
			Name: tmpl.name, Description: tmpl.description, Goal: tmpl.goal,
		}); err != nil {
			t.Errorf("%q fails template validation: %v", tmpl.name, err)
		}
		nkey := taskTemplateNKey(tmpl.name)
		if seen[nkey] {
			t.Errorf("duplicate built-in template name %q", tmpl.name)
		}
		seen[nkey] = true
		for _, want := range []string{
			"Scope: <", // scope placeholder the operator must fill in
			"do not test anything outside this scope",
			"Success criteria:",
			"Limits and stop conditions:",
			"operator approval", // no destructive action without it
			"rate/noise limits",
			"Evidence:",
		} {
			if !strings.Contains(tmpl.goal, want) {
				t.Errorf("%q goal is missing %q", tmpl.name, want)
			}
		}
		if !strings.Contains(tmpl.description, "<...>") {
			t.Errorf("%q description does not tell the operator to replace placeholders", tmpl.name)
		}
	}
}

func builtinTemplatesByName(t *testing.T, d *DB) map[string]*TaskTemplate {
	t.Helper()
	templates, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*TaskTemplate{}
	for _, tmpl := range templates {
		if tmpl.Builtin {
			out[tmpl.Name] = tmpl
		}
	}
	return out
}

// Fresh install seeds the library once; re-seeding and restarting neither
// duplicate rows nor overwrite edits, and a deleted built-in stays deleted.
func TestSeedObjectiveTemplatesIdempotentEditAndDelete(t *testing.T) {
	dsn := scratchDSN(t, "objective_templates")
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the scratch drop is armed.
	t.Cleanup(func() { d.Close() })

	seeded := builtinTemplatesByName(t, d)
	if len(seeded) != len(builtinObjectiveTemplates) {
		t.Fatalf("fresh install: want %d built-in templates, got %d", len(builtinObjectiveTemplates), len(seeded))
	}
	for _, want := range builtinObjectiveTemplates {
		got, ok := seeded[want.name]
		if !ok {
			t.Fatalf("fresh install is missing built-in template %q", want.name)
		}
		if got.Description != want.description || got.Goal != want.goal {
			t.Errorf("%q was seeded with different text", want.name)
		}
		if got.CategoryID != nil || len(got.InterceptRules) != 0 {
			t.Errorf("%q should seed without category or intercept rules: %+v", want.name, got)
		}
	}

	// Re-seed and full restart: same rows, same ids, no duplicates.
	if err := d.seedObjectiveTemplates(); err != nil {
		t.Fatal(err)
	}
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	again := builtinTemplatesByName(t, d)
	if len(again) != len(seeded) {
		t.Fatalf("after restart: want %d built-in templates, got %d", len(seeded), len(again))
	}
	for name, before := range seeded {
		if after, ok := again[name]; !ok || after.ID != before.ID {
			t.Fatalf("template %q changed identity across restart: %+v -> %+v", name, before, after)
		}
	}

	// Edit one built-in, delete another, add a user template; a restart must
	// preserve the edit, keep the deletion deleted, and leave the user's row
	// unmarked.
	edited := again[builtinObjectiveTemplates[0].name]
	editedGoal := "operator-rewritten goal"
	if _, err := d.PatchTaskTemplate(edited.ID, TaskTemplatePatch{Goal: &editedGoal}); err != nil {
		t.Fatal(err)
	}
	deleted := again[builtinObjectiveTemplates[1].name]
	if ok, err := d.DeleteTaskTemplate(deleted.ID); err != nil || !ok {
		t.Fatalf("delete built-in = %v, %v", ok, err)
	}
	user, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: "Operator template", Description: "mine", Goal: "mine",
	})
	if err != nil {
		t.Fatal(err)
	}
	if user.Builtin {
		t.Fatal("user-created template must not be marked built-in")
	}

	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	after := builtinTemplatesByName(t, d)
	if len(after) != len(builtinObjectiveTemplates)-1 {
		t.Fatalf("after edit/delete/restart: want %d built-in templates, got %d", len(builtinObjectiveTemplates)-1, len(after))
	}
	if _, ok := after[deleted.Name]; ok {
		t.Fatalf("deleted built-in %q was resurrected", deleted.Name)
	}
	if got := after[edited.Name]; got == nil || got.Goal != editedGoal {
		t.Fatalf("edited built-in was overwritten: %+v", got)
	}
}

// If the operator already has a template with a built-in's name when the seed
// first runs, their row wins: it is neither overwritten nor marked built-in,
// and the remaining built-ins still seed.
func TestSeedObjectiveTemplatesKeepsUserTemplateWithSameName(t *testing.T) {
	dsn := scratchDSN(t, "objective_templates_collision")
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// Rewind to the pre-seed state, then put a user row in the seed's way.
	if _, err := d.Exec(`DELETE FROM task_templates WHERE builtin`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, objectiveTemplatesSeedSetting); err != nil {
		t.Fatal(err)
	}
	colliding := builtinObjectiveTemplates[0]
	user, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: colliding.name, Description: "operator's own", Goal: "operator's own goal",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := d.seedObjectiveTemplates(); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTaskTemplate(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Builtin || got.Description != "operator's own" || got.Goal != "operator's own goal" {
		t.Fatalf("user template with a built-in name was modified by seed: %+v", got)
	}
	if seeded := builtinTemplatesByName(t, d); len(seeded) != len(builtinObjectiveTemplates)-1 {
		t.Fatalf("want %d seeded built-ins beside the user row, got %d", len(builtinObjectiveTemplates)-1, len(seeded))
	}
}
