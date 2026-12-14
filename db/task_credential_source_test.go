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
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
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
			t.Fatalf("%s observation replaced operator credential: %+v", source, got)
		}
	}
	input.Password = "operator-updated-test-password"
	got, err := d.UpsertTaskCredential(task.ID, input)
	if err != nil || got.Source != TaskCredentialSourceUser || got.Password != input.Password {
		t.Fatalf("operator update = %+v, err=%v", got, err)
	}
}
func TestTaskCredentialSource(t *testing.T) {
	got, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: TaskCredentialSourceTarget}).normalize()
	if err != nil || got.Source != TaskCredentialSourceTarget {
		t.Fatalf("target source = %+v %v", got, err)
	}
	got, err = (TaskCredentialInput{Domain: "app.example", Username: "u", Password: "p", Source: "loot"}).normalize()
	if err != nil || got.Source != TaskCredentialSourceUser {
		t.Fatalf("unknown source = %+v %v", got, err)
	}
	if _, err := (TaskCredentialInput{Domain: "app.example", Username: "u", Source: TaskCredentialSourceTarget}).normalize(); err == nil {
		t.Fatal("a target secret with an empty password was accepted")
	}
	if AgentWrittenCredentialSource(TaskCredentialSourceUser) || !AgentWrittenCredentialSource(TaskCredentialSourceTarget) {
		t.Fatal("target-supplied rows must be framed with agent-written credentials")
	}
}
