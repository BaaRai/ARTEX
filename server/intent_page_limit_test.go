package server

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A limit of zero or less means the default page: a negative one must not slice
// the page out of range.
func TestIntentPageIgnoresNonPositiveLimit(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := task.Store.AddIntent(map[string]any{"summary": "Probe the form"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []string{"-1", "0"} {
		code, body := g.do(t, http.MethodGet, "/api/exploration/intents?task="+task.ID+"&page=1&limit="+limit, "")
		items, _ := body["items"].([]any)
		if code != http.StatusOK || len(items) != 1 || body["has_more"] != false {
			t.Errorf("limit=%s: status %d, body %v", limit, code, body)
		}
	}
}

// ?state= filters across pages and ?counts=1 reports whole-task totals, both
// including the finished intents of a direct source task and nothing else of it.
func TestIntentPageStateFilterAndCounts(t *testing.T) {
	g := newGateServer(t)
	source := g.newTask(t, db.TaskCreateOptions{})
	sourceID, err := strconv.ParseInt(source.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	task := g.newTask(t, db.TaskCreateOptions{SourceTaskIDs: []int64{sourceID}})
	add := func(store *db.ExplorationStore, state string) {
		t.Helper()
		id, err := store.AddIntent(map[string]any{"summary": state}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.s.m.pg.Exec(`UPDATE exploration_nodes SET state=$1 WHERE id=$2`, state, id); err != nil {
			t.Fatal(err)
		}
	}
	for _, state := range []string{"done", "done", "done", "open", "blocked"} {
		add(task.Store, state)
	}
	add(source.Store, "done")
	add(source.Store, "open")

	url := "/api/exploration/intents?task=" + task.ID + "&page=1"
	// The oldest matches sit behind newer rows in other states; paging must reach them.
	before, got := "0", 0
	for range 10 {
		code, body := g.do(t, http.MethodGet, url+"&limit=2&state=done&before="+before, "")
		if code != http.StatusOK {
			t.Fatalf("status %d, body %v", code, body)
		}
		items, _ := body["items"].([]any)
		for _, item := range items {
			row := item.(map[string]any)
			if row["state"] != "done" {
				t.Errorf("state=done returned %v", row["state"])
			}
			before = fmt.Sprint(row["id"])
			got++
		}
		if body["has_more"] != true {
			break
		}
	}
	if got != 4 {
		t.Errorf("state=done paged %d intents, want 4", got)
	}

	_, body := g.do(t, http.MethodGet, url+"&state=open&counts=1", "")
	if items, _ := body["items"].([]any); len(items) != 1 {
		t.Errorf("state=open returned %d intents, want 1", len(items))
	}
	counts, _ := body["state_counts"].(map[string]any)
	if len(counts) != 3 || counts["done"] != 4.0 || counts["open"] != 1.0 || counts["blocked"] != 1.0 {
		t.Errorf("state_counts = %v, want done:4 open:1 blocked:1", counts)
	}
	if code, _ := g.do(t, http.MethodGet, url+"&state=bogus", ""); code != http.StatusBadRequest {
		t.Errorf("unknown state: status %d, want 400", code)
	}
}
