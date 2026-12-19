package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeTemplateGoalsRejectsControls(t *testing.T) {
	cases := []struct {
		name  string
		goals []TemplateGoal
	}{
		{"nul in text", []TemplateGoal{{Text: "Goal\x00text"}}},
		{"c1 control in text", []TemplateGoal{{Text: "Goal\u0085text"}}},
		{"nul in vulnclass", []TemplateGoal{{Text: "ok", VulnClass: "auth\x00"}}},
		{"control in vulnclass", []TemplateGoal{{Text: "ok", VulnClass: "auth\x01"}}},
	}
	for _, tc := range cases {
		if _, err := NormalizeTemplateGoals(tc.goals); !errors.Is(err, ErrTaskTemplateInvalid) {
			t.Errorf("%s: err=%v, want ErrTaskTemplateInvalid", tc.name, err)
		}
	}
	if got, err := NormalizeTemplateGoals([]TemplateGoal{{Text: "line one\nline two", VulnClass: "web"}}); err != nil || len(got) != 1 {
		t.Fatalf("whitespace controls should remain valid: got=%+v err=%v", got, err)
	}
}

func TestTaskTemplateCRUDAndNormalizedUniqueness(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })

	suffix := time.Now().UnixNano()
	name := fmt.Sprintf("Template %d", suffix)
	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        "  " + strings.ReplaceAll(name, " ", "   ") + "  ",
		Description: "  initial description  ",
		Goal:        "  initial goal  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskTemplate(created.ID)
		cleanupErr(t, "template", err)
	})
	if created.Name != name || created.Description != "initial description" || created.Goal != "initial goal" {
		t.Fatalf("template was not normalized: %+v", created)
	}

	if _, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: strings.ToUpper(name), Description: "duplicate", Goal: "duplicate",
	}); !errors.Is(err, ErrTaskTemplateNameConflict) {
		t.Fatalf("duplicate create error = %v, want %v", err, ErrTaskTemplateNameConflict)
	}

	got, err := d.GetTaskTemplate(created.ID)
	if err != nil || got == nil || got.Name != name {
		t.Fatalf("GetTaskTemplate = %+v, %v", got, err)
	}
	listed, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, template := range listed {
		if template.ID == created.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created template %d missing from list", created.ID)
	}

	updatedName := name + " updated"
	updated, err := d.UpdateTaskTemplate(created.ID, TaskTemplateInput{
		Name: updatedName, Description: "new description", Goal: "new goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != updatedName || updated.Description != "new description" || updated.Goal != "new goal" {
		t.Fatalf("unexpected updated template: %+v", updated)
	}

	if _, err := d.CreateTaskTemplate(TaskTemplateInput{Name: "", Description: "x", Goal: "y"}); !errors.Is(err, ErrTaskTemplateInvalid) {
		t.Fatalf("empty name error = %v, want %v", err, ErrTaskTemplateInvalid)
	}
	deleted, err := d.DeleteTaskTemplate(created.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteTaskTemplate = %v, %v", deleted, err)
	}
	deleted, err = d.DeleteTaskTemplate(created.ID)
	if err != nil || deleted {
		t.Fatalf("second DeleteTaskTemplate = %v, %v", deleted, err)
	}
}

func TestTaskTemplateGoals(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        fmt.Sprintf("Goals template %d", time.Now().UnixNano()),
		Description: "description",
		Goal:        "goal",
		Goals: []TemplateGoal{
			{Text: "  Enumerate login endpoints  ", VulnClass: "  auth  "},
			{Text: "Test access control", VulnClass: ""},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskTemplate(created.ID)
		cleanupErr(t, "template", err)
	})
	if created.Goals == nil || len(created.Goals) != 2 {
		t.Fatalf("created goals = %#v, want 2 ordered goals", created.Goals)
	}
	if created.Goals[0].Text != "Enumerate login endpoints" || created.Goals[0].VulnClass != "auth" || created.Goals[1].Text != "Test access control" {
		t.Fatalf("goals were not normalized in order: %#v", created.Goals)
	}

	empty, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name: fmt.Sprintf("Empty goals template %d", time.Now().UnixNano()), Description: "description", Goal: "goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskTemplate(empty.ID)
		cleanupErr(t, "template", err)
	})
	if empty.Goals == nil || len(empty.Goals) != 0 {
		t.Fatalf("default goals = %#v, want non-nil empty slice", empty.Goals)
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"goals":[]`) {
		t.Fatalf("JSON goals missing empty array: %s", raw)
	}

	got, err := d.GetTaskTemplate(created.ID)
	if err != nil || got == nil || len(got.Goals) != 2 || got.Goals[1].Text != "Test access control" {
		t.Fatalf("GetTaskTemplate goals = %#v, err=%v", got, err)
	}

	replacement := []TemplateGoal{{Text: "Check IDOR", VulnClass: "idor"}}
	updated, err := d.PatchTaskTemplate(created.ID, TaskTemplatePatch{Goals: replacement, SetGoals: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Goals) != 1 || updated.Goals[0].Text != "Check IDOR" || updated.Goals[0].VulnClass != "idor" {
		t.Fatalf("replaced goals = %#v", updated.Goals)
	}

	description := "patched description"
	kept, err := d.PatchTaskTemplate(created.ID, TaskTemplatePatch{Description: &description})
	if err != nil {
		t.Fatal(err)
	}
	if len(kept.Goals) != 1 || kept.Goals[0].Text != "Check IDOR" {
		t.Fatalf("omitted goals patch changed goals: %#v", kept.Goals)
	}

	cleared, err := d.PatchTaskTemplate(created.ID, TaskTemplatePatch{Goals: []TemplateGoal{}, SetGoals: true})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Goals == nil || len(cleared.Goals) != 0 {
		t.Fatalf("cleared goals = %#v, want non-nil empty slice", cleared.Goals)
	}

	bad := []struct {
		name  string
		goals []TemplateGoal
	}{
		{"empty text", []TemplateGoal{{Text: "   "}}},
		{"too many", func() []TemplateGoal {
			out := make([]TemplateGoal, MaxTaskTemplateGoals+1)
			for i := range out {
				out[i] = TemplateGoal{Text: fmt.Sprintf("goal %d", i)}
			}
			return out
		}()},
		{"long text", []TemplateGoal{{Text: strings.Repeat("x", MaxTaskTemplateGoalTextRunes+1)}}},
		{"long class", []TemplateGoal{{Text: "ok", VulnClass: strings.Repeat("x", MaxTaskTemplateGoalClassRunes+1)}}},
	}
	for _, tc := range bad {
		if _, err := d.CreateTaskTemplate(TaskTemplateInput{
			Name: fmt.Sprintf("Bad goals %s %d", tc.name, time.Now().UnixNano()), Description: "description", Goal: "goal", Goals: tc.goals,
		}); !errors.Is(err, ErrTaskTemplateInvalid) {
			t.Errorf("%s: err=%v, want ErrTaskTemplateInvalid", tc.name, err)
		}
		if _, err := d.PatchTaskTemplate(created.ID, TaskTemplatePatch{Goals: tc.goals, SetGoals: true}); !errors.Is(err, ErrTaskTemplateInvalid) {
			t.Errorf("%s patch: err=%v, want ErrTaskTemplateInvalid", tc.name, err)
		}
	}
}

func TestTaskTemplateDisjointPatchesCompose(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })

	created, err := d.CreateTaskTemplate(TaskTemplateInput{
		Name:        fmt.Sprintf("Concurrent template %d", time.Now().UnixNano()),
		Description: "initial description",
		Goal:        "initial goal",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, err := d.DeleteTaskTemplate(created.ID)
		cleanupErr(t, "template", err)
	})

	description := "description from concurrent patch"
	goal := "goal from concurrent patch"
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, patch := range []TaskTemplatePatch{{Description: &description}, {Goal: &goal}} {
		patch := patch
		wg.Go(func() {
			<-start
			_, err := d.PatchTaskTemplate(created.ID, patch)
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	got, err := d.GetTaskTemplate(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Description != description || got.Goal != goal {
		t.Fatalf("disjoint patches lost an update: %+v", got)
	}
}
