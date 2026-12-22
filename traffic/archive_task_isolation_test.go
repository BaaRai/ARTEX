package traffic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestRecoverBaseV1ArchiveDoesNotDeleteNonAssetReplay(t *testing.T) {
	tr, root := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("request"), Response: []byte("response"),
	}
	record := func(taskID int64, host string) string {
		t.Helper()
		exchange := base
		exchange.TaskID = taskID
		exchange.URL = "https://" + host + "/proof"
		id, err := tr.RecordReplay(exchange)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	assetID := record(42, "shared.example.test")
	nonAssetID := record(42, "replay-only.example.test")
	otherID := record(43, "other-replay-only.example.test")

	// This exact v1 representation was written by the base implementation. Its
	// archive contained host-selected traffic only, never non-asset task replays.
	stageDir := filepath.Join(root, hostDeleteStageParent, "base-v1")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := hostDeleteStageJournal{
		Version: 1, ArchiveID: 19, TaskID: 42,
		Hosts: []string{"shared.example.test"}, Moves: []hostDeleteStageMove{},
	}
	if err := writeHostDeleteStageJournal(filepath.Join(stageDir, hostDeleteStageJournalName), journal); err != nil {
		t.Fatal(err)
	}
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		return id == 19 && taskID == 42, nil
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 42, assetID); err != nil || ok {
		t.Fatalf("base archive asset replay remains: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 42, nonAssetID); err != nil || !ok {
		t.Fatalf("base v1 recovery deleted replay absent from its archive: ok=%v err=%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 43, otherID); err != nil || !ok {
		t.Fatalf("base v1 recovery changed another task's replay: ok=%v err=%v", ok, err)
	}
}

func TestExportTaskArchiveIsolatesOwnedReplayAndLegacyHosts(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", URL: "https://shared.example.test/proof", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
	}
	record := func(taskID int64, host, marker string) string {
		t.Helper()
		exchange := base
		exchange.TaskID = taskID
		exchange.URL = "https://" + host + "/proof"
		exchange.Request = []byte(marker)
		exchange.Response = []byte(marker + "-response")
		id, err := tr.RecordReplay(exchange)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ownedShared := record(42, "shared.example.test", "owned-shared")
	ownedElsewhere := record(42, "replay-only.example.test", "owned-replay-only")
	otherShared := record(43, "shared.example.test", "OTHER-TASK-CREDENTIAL")
	otherElsewhere := record(43, "other-replay-only.example.test", "OTHER-TASK-OFFASSET-CREDENTIAL")
	for _, host := range []string{"shared.example.test", "unrelated.example.test"} {
		id := "legacy-" + host
		insertArchiveRecoveryExchange(t, tr, id, host)
		if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET / HTTP/1.1\n", "legacy-"+host, "HTTP/1.1 200 OK\n", "legacy-response"); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	count, err := tr.ExportTaskArchive(42, []string{"shared.example.test"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("ExportTaskArchive count=%d, want own two replays plus one legacy host capture", count)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, exchange := range snapshot.Exchanges {
		ids = append(ids, exchange.ID)
		if exchange.TaskID == "43" {
			t.Fatalf("another task's replay crossed archive boundary: %+v", exchange)
		}
	}
	slices.Sort(ids)
	wantIDs := []string{ownedShared, ownedElsewhere, "legacy-shared.example.test"}
	slices.Sort(wantIDs)
	if !slices.Equal(ids, wantIDs) {
		t.Fatalf("exported IDs=%v, want %v (other shared=%s, other non-asset=%s)", ids, wantIDs, otherShared, otherElsewhere)
	}
	var archiveBytes []byte
	if err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		content, err := os.ReadFile(path)
		archiveBytes = append(archiveBytes, content...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"OTHER-TASK-CREDENTIAL", "OTHER-TASK-OFFASSET-CREDENTIAL", "legacy-unrelated.example.test"} {
		if strings.Contains(string(archiveBytes), forbidden) {
			t.Fatalf("archive leaked %q", forbidden)
		}
	}
	dst, _ := openTraffic(t)
	if imported, err := dst.ImportArchive(dir); err != nil || imported != 3 {
		t.Fatalf("ImportArchive=(%d,%v), want (3,nil)", imported, err)
	}
	for id, required := range map[string]string{
		ownedShared:                  "owned-shared-response",
		ownedElsewhere:               "owned-replay-only-response",
		"legacy-shared.example.test": "legacy-response",
	} {
		_, response, err := dst.Get(id)
		if err != nil || !strings.Contains(response, required) {
			t.Fatalf("restored %s response=%q err=%v, want %q", id, response, err, required)
		}
	}
}

func TestRecoverCommittedArchiveWithoutHostsUsesTaskBoundary(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("owned-request"), Response: []byte("owned-response"),
	}
	for _, taskID := range []int64{42, 43} {
		exchange := base
		exchange.TaskID = taskID
		exchange.URL = "https://replay-only.example.test/proof"
		if taskID == 43 {
			exchange.Response = []byte("other-recovery-response")
		}
		if _, err := tr.RecordReplay(exchange); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := tr.StageDeleteHostsExactForArchive(nil, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	simulateTrafficStageProcessExit(t, stage)
	if err := tr.RecoverHostDeleteStages(func(id, taskID int64) (bool, error) {
		return id == 17 && taskID == 42, nil
	}); err != nil {
		t.Fatal(err)
	}
	for taskID, want := range map[int64]bool{42: false, 43: true} {
		rows, err := tr.db.Query(`SELECT id FROM exchanges WHERE task_id=?`, strconv.FormatInt(taskID, 10))
		if err != nil {
			t.Fatal(err)
		}
		got := rows.Next()
		if closeErr := rows.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if got != want {
			t.Fatalf("task %d replay remains=%v, want %v", taskID, got, want)
		}
	}
}

func TestStageDeleteArchiveIncludesOwnedReplayWithoutAssets(t *testing.T) {
	tr, _ := openTraffic(t)
	base := ReplayExchange{
		Method: "POST", Status: 200, ContentType: "text/plain",
		ReqHead: "POST /proof HTTP/1.1\n", RespHead: "HTTP/1.1 200 OK\n",
		Request: []byte("owned-request"), Response: []byte("owned-response"),
	}
	owned := base
	owned.TaskID = 42
	owned.URL = "https://replay-only.example.test/proof"
	ownedID, err := tr.RecordReplay(owned)
	if err != nil {
		t.Fatal(err)
	}
	other := base
	other.TaskID = 43
	other.URL = "https://other-replay-only.example.test/proof"
	other.Response = []byte("other-task-response")
	otherID, err := tr.RecordReplay(other)
	if err != nil {
		t.Fatal(err)
	}

	stage, err := tr.StageDeleteHostsExactForArchive(nil, 17, 42)
	if err != nil {
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		t.Fatalf("archive stage deleted=%d, want only the task-owned non-asset replay", stage.Deleted())
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 42, ownedID); err != nil || ok {
		t.Fatalf("archived task replay remained in hot store: ok=%v err=%v", ok, err)
	}
	_, response, err := tr.Get(otherID)
	if err != nil || !strings.Contains(response, "other-task-response") {
		t.Fatalf("other task replay was not preserved: response=%q err=%v", response, err)
	}
}
