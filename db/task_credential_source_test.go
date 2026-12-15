package db

import "testing"

func TestTargetObservationCannotOverwriteOperatorCredential(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("credential source precedence", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete credential test task: %v", err)
		}
	}()
	input := TaskCredentialInput{Domain: "target.example", Username: "operator", Password: "declared-test-password", Source: TaskCredentialSourceUser}
	if _, err := d.UpsertTaskCredential(task.ID, input); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{TaskCredentialSourceTarget, TaskCredentialSourceAgent} {
		got, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
			Domain: input.Domain, Username: input.Username, Password: "observed-test-password", Source: source, Note: "target observation",
		})
		if err != nil {
			t.Fatal(err)
		}
		if got.Source != TaskCredentialSourceUser || got.Password != input.Password || got.Note != "" {
			t.Fatalf("%s observation replaced operator credential (stored source %q)", source, got.Source)
		}
	}
	input.Password = "operator-updated-test-password"
	got, err := d.UpsertTaskCredential(task.ID, input)
	if err != nil || got.Source != TaskCredentialSourceUser || got.Password != input.Password {
		t.Fatalf("operator update failed: source=%q, err=%v", got.Source, err)
	}
}

func TestAgentFillsEmptyOperatorCredential(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("empty operator credential", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete credential test task: %v", err)
		}
	}()
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Source: TaskCredentialSourceUser, Note: "register this",
	}); err != nil {
		t.Fatal(err)
	}
	blocked, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Password: "declared-test-password",
		Source: TaskCredentialSourceTarget, Note: "found on target",
	})
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Source != TaskCredentialSourceUser || blocked.Password != "" || blocked.Note != "register this" {
		t.Fatalf("target observation filled the operator placeholder: %+v", blocked)
	}
	filled, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Password: "observed-test-password",
		Source: TaskCredentialSourceAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	if filled.Source != TaskCredentialSourceAgent || filled.Password != "observed-test-password" || filled.Note != "register this" {
		t.Fatalf("agent did not fill the empty operator credential: %+v", filled)
	}
}

func TestTaskCredentialSource(t *testing.T) {
	got, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: TaskCredentialSourceTarget}).normalize()
	if err != nil || got.Source != TaskCredentialSourceTarget {
		t.Fatalf("target source = %q, err=%v", got.Source, err)
	}
	got, err = (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: "loot"}).normalize()
	if err != nil || got.Source != TaskCredentialSourceUser {
		t.Fatalf("unknown source = %q, err=%v", got.Source, err)
	}
	if _, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Source: TaskCredentialSourceTarget}).normalize(); err == nil {
		t.Fatal("a target secret with an empty password was accepted")
	}
	if AgentWrittenCredentialSource(TaskCredentialSourceUser) || !AgentWrittenCredentialSource(TaskCredentialSourceTarget) {
		t.Fatal("target-supplied rows must be framed with agent-written credentials")
	}
}
