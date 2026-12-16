package db

import "testing"

// The per-task intercept-judge operator policy round-trips through create,
// read, and patch. Empty means "no policy binds this task's calls".
func TestTaskJudgePolicyRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTaskWithOptions("judge-policy test", "test goal", TaskCreateOptions{
		JudgePolicy: "Scope: target-b.example only. Read-only GETs.",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, tk.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, tk.ExplorationID)
	})

	if tk.JudgePolicy != "Scope: target-b.example only. Read-only GETs." {
		t.Fatalf("created task policy = %q, want the given text", tk.JudgePolicy)
	}
	got, err := d.GetTask(tk.ID)
	if err != nil || got == nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got.JudgePolicy != "Scope: target-b.example only. Read-only GETs." {
		t.Fatalf("stored policy = %q, want the given text", got.JudgePolicy)
	}

	empty := ""
	updated, err := d.UpdateTask(tk.ID, TaskPatch{JudgePolicy: &empty})
	if err != nil || updated == nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	if updated.JudgePolicy != "" {
		t.Fatalf("policy after clear = %q, want empty", updated.JudgePolicy)
	}

	// A patch that does not mention the policy leaves it unchanged.
	kept := "only"
	if _, err := d.UpdateTask(tk.ID, TaskPatch{Name: &kept}); err != nil {
		t.Fatal(err)
	}
	again := "restored"
	if _, err := d.UpdateTask(tk.ID, TaskPatch{JudgePolicy: &again}); err != nil {
		t.Fatal(err)
	}
	got2, err := d.GetTask(tk.ID)
	if err != nil || got2 == nil {
		t.Fatalf("GetTask: %v", err)
	}
	if got2.JudgePolicy != "restored" {
		t.Fatalf("policy = %q, want restored", got2.JudgePolicy)
	}
}

// Tasks created without a policy read back with the empty default.
func TestTaskJudgePolicyDefaultsEmpty(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	tk, err := d.CreateTaskWithOptions("judge-policy default", "test goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, tk.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, tk.ExplorationID)
	})
	if tk.JudgePolicy != "" {
		t.Fatalf("default policy = %q, want empty", tk.JudgePolicy)
	}
}
