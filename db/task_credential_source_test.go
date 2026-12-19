package db

import (
	"errors"
	"testing"
)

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
		if !errors.Is(err, ErrTaskCredentialKept) {
			t.Fatalf("%s observation: err=%v", source, err)
		}
		if got.Source != TaskCredentialSourceUser || got.Password != input.Password || got.Note != "" {
			t.Fatalf("%s observation replaced operator credential (stored source %q)", source, got.Source)
		}
	}
	input.Password = "operator-updated-test-password"
	input.Note = "revised by operator"
	got, err := d.UpsertTaskCredential(task.ID, input)
	if err != nil || got.Source != TaskCredentialSourceUser || got.Password != input.Password || got.Note != "revised by operator" {
		t.Fatalf("operator update failed: source=%q note=%q err=%v", got.Source, got.Note, err)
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
	if !errors.Is(err, ErrTaskCredentialKept) {
		t.Fatalf("target observation of an empty operator row: err=%v", err)
	}
	if blocked.Source != TaskCredentialSourceUser || blocked.Password != "" || blocked.Note != "register this" {
		t.Fatalf("target observation filled the operator placeholder: %+v", blocked)
	}
	filled, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Password: "observed-test-password",
		Source: TaskCredentialSourceAgent, Note: "agent note",
	})
	if err != nil {
		t.Fatal(err)
	}
	if filled.Source != TaskCredentialSourceUser || filled.SecretSource != TaskCredentialSourceAgent || filled.Password == "" || filled.Note != "register this" {
		t.Fatalf("agent did not fill the empty operator credential: %+v", filled)
	}
	rotatedPassword := "rotated-test-pass"
	rotated, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Password: rotatedPassword,
		Source: TaskCredentialSourceAgent, Note: "agent rotation",
	})
	if err != nil {
		t.Fatalf("agent could not rotate the secret it filled: %v", err)
	}
	if rotated.Source != TaskCredentialSourceUser || rotated.SecretSource != TaskCredentialSourceAgent || rotated.Password != rotatedPassword || rotated.Note != "register this" {
		t.Fatalf("agent rotation lost operator ownership or note: %+v", rotated)
	}
	replaced, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "placeholder", Password: "target-must-not-replace",
		Source: TaskCredentialSourceTarget, Note: "found on target",
	})
	if !errors.Is(err, ErrTaskCredentialKept) {
		t.Fatalf("target observation after the agent filled the row: err=%v", err)
	}
	if replaced.Source != TaskCredentialSourceUser || replaced.SecretSource != TaskCredentialSourceAgent || replaced.Password != rotated.Password || replaced.Note != "register this" {
		t.Fatalf("target observation replaced the filled operator credential: %+v", replaced)
	}
}

func TestCredentialStoredNoteStaysOperator(t *testing.T) {
	if got := credentialStoredNote(TaskCredentialSourceUser, TaskCredentialSourceAgent, "register this", "agent note"); got != "register this" {
		t.Fatalf("agent fill replaced the operator note with %q", got)
	}
	if got := credentialStoredNote(TaskCredentialSourceUser, TaskCredentialSourceTarget, "register this", "found it"); got != "register this" {
		t.Fatalf("target write replaced the operator note with %q", got)
	}
	if got := credentialStoredNote(TaskCredentialSourceUser, TaskCredentialSourceUser, "register this", "revised by operator"); got != "revised by operator" {
		t.Fatalf("operator note = %q", got)
	}
	if got := credentialStoredNote(TaskCredentialSourceUser, TaskCredentialSourceUser, "register this", ""); got != "register this" {
		t.Fatalf("empty operator note cleared the stored note, got %q", got)
	}
	if got := credentialStoredNote(TaskCredentialSourceAgent, TaskCredentialSourceAgent, "old", "new"); got != "new" {
		t.Fatalf("agent note = %q", got)
	}
	if got := credentialStoredNote(TaskCredentialSourceAgent, TaskCredentialSourceAgent, "old", ""); got != "old" {
		t.Fatalf("empty incoming note dropped the stored note, got %q", got)
	}
}

func TestCredentialStoredSourceStaysOperator(t *testing.T) {
	if got := credentialStoredSource(TaskCredentialSourceUser, TaskCredentialSourceAgent); got != TaskCredentialSourceUser {
		t.Fatalf("agent fill relabeled the operator row as %q", got)
	}
	if got := credentialStoredSource(TaskCredentialSourceUser, TaskCredentialSourceTarget); got != TaskCredentialSourceUser {
		t.Fatalf("target write relabeled the operator row as %q", got)
	}
	if got := credentialStoredSource(TaskCredentialSourceAgent, TaskCredentialSourceTarget); got != TaskCredentialSourceTarget {
		t.Fatalf("agent row source = %q", got)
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
	if !CredentialSecretNeedsFraming(TaskCredentialSourceUser, TaskCredentialSourceAgent) {
		t.Fatal("an agent-filled operator placeholder lost its agent-written framing")
	}
	if CredentialSecretNeedsFraming(TaskCredentialSourceUser, TaskCredentialSourceUser) {
		t.Fatal("an operator-written secret was framed as agent-written")
	}
}

func TestOperatorCanRepairUnreadableCredential(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("repair credential", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete credential test task: %v", err)
		}
	}()
	repairedPassword := "repaired-test-pass"
	stored, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "operator", Password: repairedPassword,
		Source: TaskCredentialSourceUser,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials SET password='corrupt-ciphertext' WHERE id=$1`, stored.ID); err != nil {
		t.Fatal(err)
	}
	repaired, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "operator", Password: repairedPassword,
		Source: TaskCredentialSourceUser, Note: "operator recovery",
	})
	if err != nil {
		t.Fatalf("operator could not repair the unreadable row: %v", err)
	}
	if repaired.Password != repairedPassword || repaired.Note != "operator recovery" || repaired.SecretSource != TaskCredentialSourceUser {
		t.Fatalf("repaired credential = %+v", repaired)
	}
}
