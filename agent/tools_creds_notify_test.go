package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSaveTaskCredentialWakesPlanner(t *testing.T) {
	d, store, taskID := impactFixture(t)
	ensureTestSecrets(t, d)
	ts := NewToolSet(store, "human")
	ts.SetTaskID(taskID)
	woken := 0
	ts.SetNotify(func() { woken++ })

	res, err := ts.saveTaskCredential().Call(t.Context(), json.RawMessage(`{"domain":"notify.example","username":"alias","password":"secret-value","note":"rotated token"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("save_task_credential failed: err=%v result=%s", err, res.Flatten())
	}
	if woken != 1 {
		t.Fatalf("successful credential update woke planner %d times, want 1", woken)
	}

	if _, err := ts.saveTaskCredential().Call(context.Background(), json.RawMessage(`{"domain":"","username":"alias","password":"secret-value"}`), nil); err != nil {
		t.Fatal(err)
	}
	if woken != 1 {
		t.Fatalf("invalid credential update woke planner %d times, want 1", woken)
	}
}
