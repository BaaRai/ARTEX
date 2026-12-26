package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSaveTaskCredentialWakesPlanner(t *testing.T) {
	d, store, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	ts := NewToolSet(store, "human")
	ts.SetTaskID(taskID)
	woken, reset := 0, 0
	ts.SetNotify(func() { woken++ })
	ts.SetResetFrontierGate(func() { reset++ })

	res, err := ts.saveTaskCredential().Call(t.Context(), json.RawMessage(`{"domain":"notify.example","username":"alias","password":"secret-value","note":"rotated token"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("save_task_credential failed: err=%v result=%s", err, res.Flatten())
	}
	if woken != 1 || reset != 1 {
		t.Fatalf("successful credential update woke=%d reset=%d, want 1/1", woken, reset)
	}

	if _, err := ts.saveTaskCredential().Call(context.Background(), json.RawMessage(`{"domain":"","username":"alias","password":"secret-value"}`), nil); err != nil {
		t.Fatal(err)
	}
	if woken != 1 || reset != 1 {
		t.Fatalf("invalid credential update woke=%d reset=%d, want 1/1", woken, reset)
	}
}

func TestSaveTaskCredentialPreservesOperatorSourceForMainAgentOnly(t *testing.T) {
	d, store, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	if _, err := d.UpsertTaskCredential(taskID, db.TaskCredentialInput{
		Domain: "operator.example", Username: "alice", Password: "first", Source: "user", Note: "operator note",
	}); err != nil {
		t.Fatal(err)
	}
	call := func(worker, password string) db.TaskCredential {
		ts := NewToolSet(store, worker)
		ts.SetTaskID(taskID)
		payload := fmt.Sprintf(`{"domain":"operator.example","username":"alice","password":%q}`, password)
		res, err := ts.saveTaskCredential().Call(t.Context(), json.RawMessage(payload), nil)
		if err != nil || res.IsError {
			t.Fatalf("%s save failed: err=%v result=%s", worker, err, res.Flatten())
		}
		list, err := store.TaskCredentials(taskID)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range list {
			if c.Domain == "operator.example" && c.Username == "alice" {
				return c
			}
		}
		t.Fatal("credential row not found")
		return db.TaskCredential{}
	}
	// Main-agent update keeps the operator source and note (login-guard protection).
	got := call("human", "rotated-by-mainagent")
	if got.Source != "user" || got.Password != "rotated-by-mainagent" || got.Note != "operator note" {
		t.Fatalf("mainagent update = %+v, want source=user password=rotated-by-mainagent note preserved", got)
	}
	// Worker update still writes source=agent (its password may be a guess).
	got = call("work#1", "guess-by-worker")
	if got.Source != "agent" {
		t.Fatalf("worker update source = %q, want agent", got.Source)
	}
}
