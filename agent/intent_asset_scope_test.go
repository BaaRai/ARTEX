package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// An intent names assets of its own task only, and a worker is given the data of
// no other ones, also when a stored intent names them.
func TestIntentAssetsStayInTheTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()
	assets := d.Assets()
	task := func(name string, sources ...int64) *db.Task {
		t.Helper()
		created, err := d.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{SourceTaskIDs: sources})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(created.ID) })
		return created
	}
	service := func(name string, taskID int64) int64 {
		t.Helper()
		id, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
			URL: fmt.Sprintf("https://%s.intent-%d-%s.invalid/", name, stamp, name), TaskID: taskID,
			Auth: []map[string]any{{"username": name, "password": "pw-of-" + name}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{id}) })
		return id
	}
	source, foreign := task("source"), task("foreign")
	own := task("own", source.ID)
	ownID, sourceID, scopedID := service("own", own.ID), service("source", source.ID), service("scoped", 0)
	foreignID, loneID := service("foreign", foreign.ID), service("lone", 0)
	if _, err := assets.AddOperatorScope(own.ID, "root_domain", fmt.Sprintf("intent-%d-scoped.invalid", stamp), "test scope"); err != nil {
		t.Fatal(err)
	}

	ts := d.Exploration(own.ExplorationID)
	tools := NewToolSet(ts, "planner")
	tools.SetAssetStore(assets, d.Companies())
	tools.SetTaskID(own.ID)
	for _, tc := range []struct {
		name string
		id   int64
		ok   bool
	}{{"own", ownID, true}, {"source", sourceID, true}, {"scoped", scopedID, true}, {"foreign", foreignID, false}, {"lone", loneID, false}} {
		out := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"summary":"read the %s page","asset_ids":[%d]}`, tc.name, tc.id))
		if out.IsError == tc.ok {
			t.Errorf("add_intent on the %s asset: %s", tc.name, out.Flatten())
		}
		if !tc.ok && (!strings.Contains(out.Flatten(), fmt.Sprintf("[%d] are not assets of this task", tc.id)) || strings.Contains(out.Flatten(), tc.name+".intent-")) {
			t.Errorf("refusal for the %s asset: %s", tc.name, out.Flatten())
		}
	}
	batch := callGuardTool(t, tools.addIntent(), fmt.Sprintf(`{"intents":[{"summary":"map the own host","asset_ids":[%d]},{"summary":"map both","asset_ids":[%d,%d]}]}`, ownID, ownID, foreignID)).Flatten()
	var result struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(batch), &result); err != nil || len(result.IDs) != 2 || result.IDs[0] <= 0 || result.IDs[1] != 0 ||
		!strings.Contains(result.Errors["1"], fmt.Sprintf("[%d] are not assets of this task", foreignID)) {
		t.Errorf("batch add_intent: %s (%v)", batch, err)
	}

	payload := map[string]any{"summary": "look at all of them", "asset_ids": []int64{ownID, sourceID, scopedID, foreignID, loneID}}
	intent, err := ts.AddNode("intent", payload, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	prov := &captureReqProvider{}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 2)
	if _, _, err := w.Execute(t.Context(), "work#1", own.ID, assets, ts, &db.Node{ID: intent, Payload: raw}, passHooks{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	messages, _ := json.Marshal(prov.last().Messages)
	for name, want := range map[string]bool{"own": true, "source": true, "scoped": true, "foreign": false, "lone": false} {
		if got := strings.Contains(string(messages), "https://"+name+".intent-"); got != want {
			t.Errorf("the worker is given the %s asset = %v, want %v", name, got, want)
		}
	}
	for name, want := range map[string]bool{"own": true, "source": true, "foreign": false, "lone": false} {
		if got := strings.Contains(string(messages), "pw-of-"+name); got != want {
			t.Errorf("the worker is given the login of the %s asset = %v, want %v", name, got, want)
		}
	}
	var scoped int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND domain LIKE '%foreign.invalid'`, own.ID).Scan(&scoped); err != nil || scoped != 0 {
		t.Errorf("%d scope rows name the host of another task (%v)", scoped, err)
	}
}
