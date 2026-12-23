package db

import (
	"context"
	"testing"
)

func strPtr(s string) *string { return &s }
func intPtr(n int) *int       { return &n }

// A draft is a real task row that nothing of has run yet: it is listed, it is
// editable, and only StartTaskDraft moves it on. These run against PostgreSQL
// and skip when none is reachable.
func TestDraftTaskStaysDraftUntilStarted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()

	task, err := d.CreateTaskWithContext(ctx, "draft description", "", TaskCreateOptions{Draft: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if task.Status != "draft" {
		t.Fatalf("a task created with Draft must be saved as a draft, got %q", task.Status)
	}
	if !IsDraft(task.Status) {
		t.Fatal("IsDraft must recognize the stored draft status")
	}
	listed, err := d.ListTasks()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, candidate := range listed {
		if candidate.ID == task.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("a draft must appear in the task list, like any other saved task")
	}

	updated, err := d.UpdateTaskDraft(task.ID, TaskDraftPatch{
		Description:    strPtr("edited description"),
		Goal:           strPtr("find the admin panel on https://example.test"),
		TimeoutSeconds: intPtr(900),
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated == nil {
		t.Fatal("a draft edit matched no row")
	}
	if updated.Description != "edited description" || updated.Goal == "" || updated.TimeoutSeconds != 900 {
		t.Fatalf("draft edit did not persist: %+v", updated)
	}
	if updated.Status != "draft" {
		t.Fatalf("editing a draft must not start it, got %q", updated.Status)
	}

	started, err := d.StartTaskDraft(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if started == nil || started.Status != "created" {
		t.Fatalf("start must move the draft to created, got %+v", started)
	}
	// The guard is the whole point: a second start (two clicks, two operators)
	// matches no row and must not report a task to launch.
	again, err := d.StartTaskDraft(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again != nil {
		t.Fatalf("a second start won the transition: %+v", again)
	}
	// Editing after the start must be refused for the same reason: the guard, not
	// a read-then-write check, decides.
	afterStart, err := d.UpdateTaskDraft(task.ID, TaskDraftPatch{Description: strPtr("late edit")})
	if err != nil {
		t.Fatal(err)
	}
	if afterStart != nil {
		t.Fatalf("a started task accepted a draft edit: %+v", afterStart)
	}
	stored, err := d.GetTask(task.ID)
	if err != nil || stored == nil {
		t.Fatalf("read back: %+v err=%v", stored, err)
	}
	if stored.Description == "late edit" {
		t.Fatal("the refused edit was written anyway")
	}
}

// A normal create is untouched by the draft path.
func TestCreateWithoutDraftIsCreated(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithContext(context.Background(), "ordinary task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if task.Status != "created" {
		t.Fatalf("a normal create must stay created, got %q", task.Status)
	}
	if draft, err := d.StartTaskDraft(task.ID); err != nil || draft != nil {
		t.Fatalf("StartTaskDraft must not touch a task that was never a draft: %+v err=%v", draft, err)
	}
}
