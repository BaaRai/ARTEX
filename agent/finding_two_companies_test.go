package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Two companies can use the same private address, which is one asset row. The finding
// of the second company is then no repeat of the first one's. The address is a
// documentation one here; it stands for any address both networks use.
func TestFindingOfAnotherCompanyIsNoRepeat(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	company := map[string]int64{}
	for _, name := range []string{"Example One", "Example Two", "Example Three"} {
		id, err := d.Companies().UpsertByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, id) })
		company[name] = id
	}
	for _, c := range []struct {
		name          string
		first, second []string
		unapproved    bool // the company of the second task is only proposed
		repeat        bool
	}{
		{name: "two companies", first: []string{"Example One"}, second: []string{"Example Two"}},
		{name: "same company", first: []string{"Example One"}, second: []string{"Example One"}, repeat: true},
		{name: "one company in common", first: []string{"Example One", "Example Two"}, second: []string{"Example Two", "Example Three"}, repeat: true},
		{name: "no company", repeat: true},
		{name: "only the first known", first: []string{"Example One"}, repeat: true},
		{name: "only the second known", second: []string{"Example Two"}, repeat: true},
		{name: "second not approved", first: []string{"Example One"}, second: []string{"Example Two"}, unapproved: true, repeat: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			report := func(companies []string, approved bool) (*db.Task, int64) {
				t.Helper()
				task, err := d.CreateTask("two companies", "fixture", nil, 0, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
				for _, name := range companies {
					if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',$3)`, task.ID, company[name], approved); err != nil {
						t.Fatal(err)
					}
				}
				asset, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "192.0.2.49", TaskID: task.ID})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{asset}) })
				ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
				ts.SetTaskID(task.ID)
				raw, _ := json.Marshal(map[string]any{"vulnclass": "sqli", "name": "SQL injection", "severity": "high", "summary": "SQL injection in the search", "evidence": "GET http://192.0.2.49/search?q=1", "asset_ids": []int64{asset}})
				if res := callGuardTool(t, ts.addFinding(), string(raw)); res.IsError {
					t.Fatal(res.Flatten())
				}
				return task, asset
			}
			report(c.first, true)
			task, asset := report(c.second, !c.unapproved)

			// The pool both duplicate checks read, then what the report led to.
			pool, err := d.Exploration(task.ExplorationID).FindingsSharingAssets([]int64{asset}, task.ID, 10)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(pool) > 0; got != c.repeat {
				t.Errorf("finding of the first task offered as a repeat: %v, want %v", got, c.repeat)
			}
			var stored int
			if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if got := stored == 0; got != c.repeat {
				t.Errorf("the second task has %d findings, repeat = %v", stored, c.repeat)
			}
		})
	}
}
