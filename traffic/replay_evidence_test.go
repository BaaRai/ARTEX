package traffic

import (
	"context"
	"strings"
	"testing"
)

func TestStageDeleteTaskPreservesSameHostReplayOwnedByOtherTask(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", URL: "https://shared.example.test/proof", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("owned-request"), Response: []byte("owned-response"),
	}
	owned := base
	owned.TaskID = 42
	ownedID, err := tr.RecordReplay(owned)
	if err != nil {
		t.Fatal(err)
	}
	other := base
	other.TaskID = 43
	other.URL = "https://shared.example.test/other-proof"
	other.Response = []byte("other-task-proof")
	otherID, err := tr.RecordReplay(other)
	if err != nil {
		t.Fatal(err)
	}

	stage, err := tr.StageDeleteTask(42, []string{"shared.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Errorf("task cleanup deleted %d exchanges, want only its own exchange", deleted)
	}
	if ok, err := tr.ExchangeExists(context.Background(), ownedID); err != nil || ok {
		t.Errorf("owning task replay survived deletion: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, otherID); err != nil || !ok {
		t.Fatalf("same-host replay owned by another task was deleted: ok=%v err=%v", ok, err)
	}
	_, response, err := tr.Get(otherID)
	if err != nil || !strings.Contains(response, "other-task-proof") {
		t.Fatalf("other task's replay evidence is unreadable: response=%q err=%v", response, err)
	}
}

func TestStageDeleteArchivePreservesSameHostReplayOwnedByOtherTask(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", URL: "https://archive-shared.example.test/proof", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("archived-request"), Response: []byte("archived-response"),
	}
	owned := base
	owned.TaskID = 42
	ownedID, err := tr.RecordReplay(owned)
	if err != nil {
		t.Fatal(err)
	}
	other := base
	other.TaskID = 43
	other.URL = "https://archive-shared.example.test/other-proof"
	other.Response = []byte("other-task-archive-proof")
	otherID, err := tr.RecordReplay(other)
	if err != nil {
		t.Fatal(err)
	}

	stage, err := tr.StageDeleteHostsExactForArchive([]string{"archive-shared.example.test"}, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	deleted := stage.Deleted()
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Errorf("archive cleanup deleted %d exchanges, want only its own exchange", deleted)
	}
	if ok, err := tr.ExchangeExists(context.Background(), ownedID); err != nil || ok {
		t.Errorf("owning task replay survived deletion: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, otherID); err != nil || !ok {
		t.Fatalf("archive deleted replay owned by another task: ok=%v err=%v", ok, err)
	}
	_, response, err := tr.Get(otherID)
	if err != nil || !strings.Contains(response, "other-task-archive-proof") {
		t.Fatalf("other task's replay evidence is unreadable after archive: response=%q err=%v", response, err)
	}
}

func TestRecoverCommittedArchivePreservesOtherTaskReplayOnSharedHost(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", URL: "https://recover-shared.example.test/proof", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("recover-request"), Response: []byte("recover-response"),
	}
	owned := base
	owned.TaskID = 42
	ownedID, err := tr.RecordReplay(owned)
	if err != nil {
		t.Fatal(err)
	}
	other := base
	other.TaskID = 43
	other.URL = "https://recover-shared.example.test/other-proof"
	other.Response = []byte("other-task-recovery-proof")
	otherID, err := tr.RecordReplay(other)
	if err != nil {
		t.Fatal(err)
	}

	stage, err := tr.StageDeleteHostsExactForArchive([]string{"recover-shared.example.test"}, 19, 42)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		return id == 19 && taskID == 42, nil
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExists(context.Background(), ownedID); err != nil || ok {
		t.Errorf("archived task replay survived committed recovery: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, otherID); err != nil || !ok {
		t.Fatalf("committed recovery deleted another task's replay: ok=%v err=%v", ok, err)
	}
	_, response, err := tr.Get(otherID)
	if err != nil || !strings.Contains(response, "other-task-recovery-proof") {
		t.Fatalf("other task's replay evidence is unreadable after recovery: response=%q err=%v", response, err)
	}
}

func TestReplayEvidenceTaskScopeAndOwnedDeletion(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", URL: "https://api.example.test/proof", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\nCookie: session=proof-secret\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("proof-request"), Response: []byte("proof-response"),
	}
	for _, taskID := range []int64{0, -1} {
		input := base
		input.TaskID = taskID
		if _, err := tr.RecordReplay(input); err == nil {
			t.Fatalf("unowned replay with task %d was recorded", taskID)
		}
	}
	owned := base
	owned.TaskID = 42
	id, err := tr.RecordReplay(owned)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 42, id); err != nil || !ok {
		t.Fatalf("owning task cannot bind replay: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, id); err != nil || ok {
		t.Fatalf("foreign task can bind replay: ok=%v err=%v", ok, err)
	}

	get := scopedTrafficTool(t, tr.ScopedTools(func(context.Context) []int64 { return []int64{42} }), "traffic_get")
	if isErr, out := callScopedTrafficTool(t, context.Background(), get, `{"id":"`+id+`"}`); isErr || !strings.Contains(out, "proof-response") {
		t.Fatalf("owning task could not read replay: error=%v out=%q", isErr, out)
	}
	get = scopedTrafficTool(t, tr.ScopedTools(func(context.Context) []int64 { return []int64{43} }), "traffic_get")
	if isErr, out := callScopedTrafficTool(t, context.Background(), get, `{"id":"`+id+`"}`); !isErr || strings.Contains(out, "proof-secret") || strings.Contains(out, "proof-response") {
		t.Fatalf("foreign task read replay evidence: error=%v out=%q", isErr, out)
	}

	other := base
	other.TaskID = 43
	other.URL = "https://other.example.test/proof"
	otherID, err := tr.RecordReplay(other)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := tr.StageDeleteTask(42, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := stage.Deleted(); got != 1 {
		t.Fatalf("owned stage deleted %d exchanges, want 1", got)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExists(context.Background(), id); err != nil || ok {
		t.Fatalf("owned replay survived deletion: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, otherID); err != nil || !ok {
		t.Fatalf("other task's replay was deleted: ok=%v err=%v", ok, err)
	}
}
