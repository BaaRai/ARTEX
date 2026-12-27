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
	epochKey := coverageEpochKey(task.ID)
	if err := d.SetSetting(epochKey, "{}"); err != nil {
		t.Fatal(err)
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
	if _, ok, err := d.GetSetting(epochKey); err != nil || !ok {
		t.Fatalf("agent write reset operator coverage epochs: present=%v err=%v", ok, err)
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

func TestLegacyCredentialWritesReconcileSecretSource(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("legacy credential writer", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete credential test task: %v", err)
		}
	}()

	stored, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "legacy.example", Username: "operator", Password: "agent-owned",
		Source: TaskCredentialSourceAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyOperatorPassword, err := sealSecret(colCredPass, "operator-owned")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials
SET password=$2, source=$3, note=$4, updated_at=now()
WHERE id=$1`,
		stored.ID, legacyOperatorPassword, TaskCredentialSourceUser, "legacy operator update"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.TaskCredentials(task.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("legacy operator update = %+v, %v", rows, err)
	}
	if rows[0].Source != TaskCredentialSourceUser || rows[0].SecretSource != TaskCredentialSourceUser {
		t.Fatalf("legacy operator update secret source = %+v", rows[0])
	}
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "legacy.example", Username: "operator", Password: "agent-overwrite",
		Source: TaskCredentialSourceAgent,
	}); !errors.Is(err, ErrTaskCredentialKept) {
		t.Fatalf("agent overwrote legacy operator secret: %v", err)
	}

	legacyAgentPassword, err := sealSecret(colCredPass, "legacy-agent-insert")
	if err != nil {
		t.Fatal(err)
	}
	var insertedID int64
	if err := d.QueryRow(`INSERT INTO task_credentials
(task_id, domain, username, password, source, note)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING id`,
		task.ID, "legacy-insert.example", "agent", legacyAgentPassword,
		TaskCredentialSourceAgent, "legacy agent insert").Scan(&insertedID); err != nil {
		t.Fatal(err)
	}
	var secretSource string
	if err := d.QueryRow(`SELECT secret_source FROM task_credentials WHERE id=$1`, insertedID).Scan(&secretSource); err != nil {
		t.Fatal(err)
	}
	if secretSource != TaskCredentialSourceAgent {
		t.Fatalf("legacy agent insert secret source = %q", secretSource)
	}
}

func TestTargetCredentialHiddenFromLegacyReaders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("target credential compatibility", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete target credential test task: %v", err)
		}
	}()

	const targetPassword = "target-secret-for-legacy-reader"
	stored, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "target.example", Username: "recovered", Password: targetPassword,
		Source: TaskCredentialSourceTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	var legacySecret, targetSecret, writeToken string
	if err := d.QueryRow(`SELECT password, target_secret, secret_write_token
		FROM task_credentials WHERE id=$1`, stored.ID).
		Scan(&legacySecret, &targetSecret, &writeToken); err != nil {
		t.Fatal(err)
	}
	if legacySecret != "" || targetSecret == "" || writeToken == "" {
		t.Fatalf("target storage split = legacy:%q target:%q token:%q", legacySecret, targetSecret, writeToken)
	}
	rows, err := d.TaskCredentials(task.ID)
	if err != nil || len(rows) != 1 || rows[0].Password != targetPassword {
		t.Fatalf("new reader target credential = %+v, %v", rows, err)
	}

	const legacyTargetPassword = "legacy-writer-target-secret"
	legacyCiphertext, err := sealSecret(colCredPass, legacyTargetPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials
SET password=$2, source=$3, note=$4, updated_at=now()
WHERE id=$1`, stored.ID, legacyCiphertext, TaskCredentialSourceTarget, "legacy target update"); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT password, target_secret
		FROM task_credentials WHERE id=$1`, stored.ID).
		Scan(&legacySecret, &targetSecret); err != nil {
		t.Fatal(err)
	}
	if legacySecret != "" || targetSecret == "" {
		t.Fatalf("legacy target update storage split = legacy:%q target:%q", legacySecret, targetSecret)
	}
	rows, err = d.TaskCredentials(task.ID)
	if err != nil || len(rows) != 1 || rows[0].Password != legacyTargetPassword {
		t.Fatalf("legacy target update credential = %+v, %v", rows, err)
	}

	const legacyOperatorPassword = "legacy-operator-after-target"
	legacyOperatorCiphertext, err := sealSecret(colCredPass, legacyOperatorPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials
SET password=$2, source=$3, note=$4, updated_at=now()
WHERE id=$1`, stored.ID, legacyOperatorCiphertext, TaskCredentialSourceUser, "legacy target-to-user update"); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT password, target_secret
		FROM task_credentials WHERE id=$1`, stored.ID).
		Scan(&legacySecret, &targetSecret); err != nil {
		t.Fatal(err)
	}
	if targetSecret != "" {
		t.Fatalf("legacy target-to-user update retained target secret: %q", targetSecret)
	}
	rows, err = d.TaskCredentials(task.ID)
	if err != nil || len(rows) != 1 || rows[0].Password != legacyOperatorPassword || rows[0].Source != TaskCredentialSourceUser {
		t.Fatalf("legacy target-to-user credential = %+v, %v", rows, err)
	}
}

func TestLegacySameSourceOperatorUpdateRestoresProvenance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("legacy same-source operator update", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete same-source credential test task: %v", err)
		}
	}()

	stored, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "legacy.example", Username: "operator", Source: TaskCredentialSourceUser, Note: "register this",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "legacy.example", Username: "operator", Password: "agent-filled",
		Source: TaskCredentialSourceAgent,
	}); err != nil {
		t.Fatal(err)
	}
	legacyOperatorPassword, err := sealSecret(colCredPass, "operator-recovered")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_credentials
SET password=$2, source=$3, note=$4, updated_at=now()
WHERE id=$1`, stored.ID, legacyOperatorPassword, TaskCredentialSourceUser, "legacy same-source operator update"); err != nil {
		t.Fatal(err)
	}
	rows, err := d.TaskCredentials(task.ID)
	if err != nil || len(rows) != 1 || rows[0].SecretSource != TaskCredentialSourceUser {
		t.Fatalf("legacy same-source operator update provenance = %+v, %v", rows, err)
	}
	if _, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "legacy.example", Username: "operator", Password: "agent-overwrite",
		Source: TaskCredentialSourceAgent,
	}); !errors.Is(err, ErrTaskCredentialKept) {
		t.Fatalf("agent overwrote legacy operator secret: %v", err)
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

func TestCredentialStoredNoteClearsWhenSourceChanges(t *testing.T) {
	for _, from := range []string{TaskCredentialSourceTarget, TaskCredentialSourceAgent} {
		for _, to := range []string{TaskCredentialSourceTarget, TaskCredentialSourceAgent, TaskCredentialSourceUser} {
			if from == to {
				continue
			}
			if got := credentialStoredNote(from, to, "old note", ""); got != "" {
				t.Errorf("%s to %s kept the previous source's note %q", from, to, got)
			}
			if got := credentialStoredNote(from, to, "old note", "new note"); got != "new note" {
				t.Errorf("%s to %s note = %q, want new note", from, to, got)
			}
		}
	}
}

func TestTargetCredentialNoteClearedOnOperatorTakeover(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("credential note provenance", "test note provenance", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete credential test task: %v", err)
		}
	}()
	in := TaskCredentialInput{Domain: "example.test", Username: "user", Password: "test-secret", Source: TaskCredentialSourceTarget, Note: "observed note"}
	initial, err := d.UpsertTaskCredential(task.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	in.Note = ""
	if same, err := d.UpsertTaskCredential(task.ID, in); err != nil || same.Note != initial.Note {
		t.Fatalf("same-source update lost note: note=%q, err=%v", same.Note, err)
	}
	in.Source, in.Password = TaskCredentialSourceUser, ""
	taken, err := d.UpsertTaskCredential(task.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if taken.ID != initial.ID || taken.Source != TaskCredentialSourceUser || taken.SecretSource != TaskCredentialSourceUser || taken.Password != "" || taken.Note != "" {
		t.Fatalf("operator takeover did not clear the previous provenance: source=%q, secret source=%q, note=%q", taken.Source, taken.SecretSource, taken.Note)
	}
	list, err := d.TaskCredentials(task.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("read persisted credential: count=%d err=%v", len(list), err)
	}
	if list[0].ID != initial.ID || list[0].Source != TaskCredentialSourceUser || list[0].SecretSource != TaskCredentialSourceUser || list[0].Note != "" || list[0].Password != "" {
		t.Fatal("persisted credential retained previous provenance")
	}
}

func TestTaskCredentialProjectionOmitsTargetSecret(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("credential projection", "test credential privacy", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	legacy, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "example.test", Username: "operator", Password: "synthetic-operator-secret", Source: TaskCredentialSourceUser,
	})
	if err != nil {
		t.Fatal(err)
	}
	secret := "synthetic-target-secret-that-must-stay-private"
	target, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{
		Domain: "example.test", Username: "observed", Password: secret, Note: secret, Source: TaskCredentialSourceTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Do not decrypt target values just to show metadata, even when the stored
	// ciphertext cannot be opened.
	if _, err := d.Exec(`UPDATE task_credentials SET target_secret='unreadable' WHERE id=$1`, target.ID); err != nil {
		t.Fatal(err)
	}
	for _, includeLegacy := range []bool{false, true} {
		rows, err := d.taskCredentialProjections(task.ID, includeLegacy)
		if err != nil || len(rows) != 2 {
			t.Fatalf("projection count=%d err=%v", len(rows), err)
		}
		if rows[0].ID != legacy.ID || !rows[0].HasPassword || (rows[0].Password != "") != includeLegacy {
			t.Fatal("legacy projection did not respect the explicit read mode")
		}
		if rows[1].ID != target.ID || !rows[1].HasPassword || rows[1].Password != "" || rows[1].Note != "" || rows[1].Source != TaskCredentialSourceTarget {
			t.Fatal("target projection retained sensitive fields or lost provenance")
		}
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
