package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

func TestCredentialCaptureRedactsPayloadAndKnownValues(t *testing.T) {
	r := &credentialCaptureRedactor{}
	secret := "synthetic-sensitive-credential-with-quote-\""
	input, err := json.Marshal(map[string]any{"password": secret, "note": "record " + secret, "domain": "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	projected := r.payload("save_task_credential", string(input))
	var view map[string]any
	if err := json.Unmarshal([]byte(projected), &view); err != nil {
		t.Fatal(err)
	}
	if view["password"] != "[redacted]" || view["domain"] != "example.test" || strings.Contains(view["note"].(string), secret) {
		t.Fatal("credential projection lost audit metadata or retained a secret")
	}
	if got := r.text("observed " + secret); strings.Contains(got, secret) {
		t.Fatal("known credential was retained in text")
	}
	for _, raw := range []string{"unparseable secret-bearing output", `"unstructured credential value"`} {
		if got := r.payload("list_task_credentials", raw); got != "[credential detail redacted]" {
			t.Fatal("unstructured credential payload was retained")
		}
	}
}

func TestTargetCredentialProjectionDoesNotPersistStoredSecret(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("credential projection test", "verify private metadata", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Exploration(task.ExplorationID)
	secret := "synthetic-target-secret-never-in-projection"
	if _, err := d.UpsertTaskCredential(task.ID, db.TaskCredentialInput{
		Domain: "example.test", Username: "observed", Password: secret, Note: secret, Source: db.TaskCredentialSourceTarget,
	}); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{ts: store, taskID: task.ID}
	overview, err := json.Marshal(ts.taskCredentialOverview())
	if err != nil || strings.Contains(string(overview), secret) || strings.Contains(string(overview), `"password"`) {
		t.Fatal("overview exposed the target secret")
	}
	listing, err := ts.listTaskCredentials().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || listing.IsError || strings.Contains(listing.Flatten(), secret) || !strings.Contains(listing.Flatten(), `"has_password":true`) {
		t.Fatal("credential list did not keep the target secret private")
	}
	filtered, err := ts.listTaskCredentials().Call(context.Background(), json.RawMessage(`{"domain":"example.test"}`), nil)
	if err != nil || filtered.IsError || strings.Contains(filtered.Flatten(), secret) || !strings.Contains(filtered.Flatten(), `"has_password":true`) {
		t.Fatal("filtered credential list exposed the target secret")
	}
	// Exercise a metadata read through the actual recorder. The retained record
	// must include the tool event, but never the previously stored target value.
	tx := transcript.NewStore(t.TempDir())
	opts := agentcore.Options{
		Provider:   toolCallThenStop("list_task_credentials", "{}"),
		Tools:      []tool.CoreTool{ts.listTaskCredentials()},
		Transcript: tx, SessionID: "credential-projection", WorkingDir: t.TempDir(), MaxTurns: 2,
		PermissionMode: permission.ModeBypass,
	}
	var count int
	emit := func(a db.Activity) {
		if a.Kind != "tool_use" && a.Kind != "tool_result" {
			return
		}
		count++
		if a.Kind == "tool_result" && a.IsError {
			t.Error("credential operation did not complete")
		}
		if _, err := store.AppendActivity(a); err != nil {
			t.Errorf("append activity: %v", err)
		}
		if err := store.EnqueueActivity(a, "fixture"); err != nil {
			t.Errorf("enqueue activity: %v", err)
		}
	}
	_, _, err = captureRun(t.Context(), opts, "review credential metadata", emit)
	if err != nil || count != 2 {
		t.Fatalf("capture events=%d err=%v", count, err)
	}
	raw, err := os.ReadFile(tx.MainPath("credential-projection"))
	if err != nil || strings.Contains(string(raw), secret) || !strings.Contains(string(raw), "has_password") {
		t.Fatal("recorded metadata read omitted its audit event or exposed the target secret")
	}
	// A new credential input is also scrubbed at the ARTEX activity boundary.
	// The SDK's raw transcript recorder has no filtering hook, so this separate
	// case exercises activity persistence without enabling that recorder.
	saveSecret := "synthetic-new-credential-input-secret"
	input, err := json.Marshal(map[string]any{"domain": "example.test", "username": "new-observed", "password": saveSecret, "recovered": true})
	if err != nil {
		t.Fatal(err)
	}
	opts.Provider = toolCallThenStop("save_task_credential", string(input))
	opts.Tools = []tool.CoreTool{ts.saveTaskCredential()}
	opts.Transcript = nil
	_, _, err = captureRun(t.Context(), opts, "record fixture metadata", emit)
	if err != nil || count != 4 {
		t.Fatalf("capture events=%d err=%v", count, err)
	}
	for _, value := range []string{secret, saveSecret} {
		var activityLeak, outboxLeak bool
		if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM activity WHERE exploration_id=$1 AND (strpos(COALESCE(summary,''),$2)>0 OR strpos(COALESCE(detail,''),$2)>0))`, task.ExplorationID, value).Scan(&activityLeak); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT EXISTS (SELECT 1 FROM activity_outbox WHERE exploration_id=$1 AND strpos(payload::text,$2)>0)`, task.ExplorationID, value).Scan(&outboxLeak); err != nil {
			t.Fatal(err)
		}
		if activityLeak || outboxLeak {
			t.Fatal("target secret reached persisted activity or outbox")
		}
	}
}
