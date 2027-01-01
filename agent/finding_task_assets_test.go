package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// All tasks share one asset table, so an id a model made up usually exists. A
// finding must not name the system of another task because of that.
func TestReportFindingRefusesAssetsOfAnotherTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	newTask := func(name string) *db.Task {
		t.Helper()
		task, err := d.CreateTask(name, "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
		return task
	}
	host := func(domain string, task *db.Task) int64 {
		t.Helper()
		id, err := d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: domain, TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{id}) })
		return id
	}
	task, source, other := newTask("finding assets own"), newTask("finding assets source"), newTask("finding assets other")
	if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, task.ID, source.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().AddOperatorScope(task.ID, "exact_host", "scoped.fta.example.com", "test"); err != nil {
		t.Fatal(err)
	}
	own := host("own.fta.example.com", task)
	inherited := host("source.fta.example.com", source)
	scoped := host("scoped.fta.example.com", other) // found by another task, in the approved scope of this one
	foreign := host("foreign.fta.example.net", other)

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	for _, c := range []struct {
		name    string
		ids     []int64
		refused bool
	}{
		{"own asset", []int64{own}, false},
		{"asset of a source task", []int64{inherited}, false},
		{"asset in the approved scope", []int64{scoped}, false},
		{"no asset", nil, false},
		{"asset of another task", []int64{foreign}, true},
		{"own and foreign asset", []int64{own, foreign}, true},
		{"id that does not exist", []int64{1 << 60}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"vulnclass": "xss", "name": c.name, "severity": "low", "summary": "XSS in the search", "asset_ids": c.ids, "force_register": true})
			res := callGuardTool(t, ts.addFinding(), string(raw))
			var stored []string
			rows, err := d.Query(`SELECT COALESCE(asset_ids,'[]')::text FROM findings WHERE task_id=$1 AND name=$2`, task.ID, c.name)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var ids string
				if err := rows.Scan(&ids); err != nil {
					t.Fatal(err)
				}
				stored = append(stored, ids)
			}
			if c.refused {
				if !res.IsError || len(stored) != 0 {
					t.Fatalf("stored with assets %v: %s", stored, res.Flatten())
				}
				if text := res.Flatten(); !strings.Contains(text, "NOT registered") || !strings.Contains(text, "scoped.fta.example.com") || strings.Contains(text, "foreign") {
					t.Errorf("the answer must name the assets of this task, and not the other: %s", text)
				}
				return
			}
			want, _ := json.Marshal(append([]int64{}, c.ids...))
			if res.IsError || !slices.Equal(stored, []string{string(want)}) {
				t.Fatalf("stored %v, want %s: %s", stored, want, res.Flatten())
			}
		})
	}

	t.Run("a sibling branch won meanwhile", func(t *testing.T) {
		ctx, stop := context.WithCancelCause(context.Background())
		stop(AbortSiblingWon)
		raw, _ := json.Marshal(map[string]any{"vulnclass": "xss", "name": "sibling", "severity": "low", "summary": "XSS in the search", "asset_ids": []int64{own}, "force_register": true})
		res, err := ts.addFinding().Call(ctx, raw, nil)
		if err != nil || res.IsError {
			t.Fatalf("the report that began was lost: %v %s", err, res.Flatten())
		}
	})
}
