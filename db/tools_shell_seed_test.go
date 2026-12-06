package db

import (
	"encoding/json"
	"testing"
)

// Onda 10 / E4: shell rows seed once, keep their kind, and never let a second
// boot overwrite an edited description.

func TestSeedShellToolIdempotentAndTyped(t *testing.T) {
	d := openTargetDB(t)
	agents, _ := json.Marshal([]string{"worker"})

	if err := d.SeedShellTool("e4_probe_bin", "desc one", agents); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedShellTool("e4_probe_bin", "desc TWO would win if not first-insert", agents); err != nil {
		t.Fatal(err)
	}

	rows, err := d.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, row := range rows {
		if row.Key != "e4_probe_bin" {
			continue
		}
		found++
		if row.Kind != "shell" {
			t.Errorf("kind = %q, want shell", row.Kind)
		}
		if !row.Enabled {
			t.Error("seeded shell row must be enabled")
		}
		if row.Description != "desc one" {
			t.Errorf("description = %q, want the FIRST insert (ON CONFLICT DO NOTHING)", row.Description)
		}
		hasWorker := false
		for _, a := range row.Agents {
			if a == "worker" {
				hasWorker = true
			}
		}
		if !hasWorker {
			t.Errorf("agents = %v, want worker bound", row.Agents)
		}
	}
	if found != 1 {
		t.Fatalf("rows with key e4_probe_bin = %d, want exactly 1 (idempotent seed)", found)
	}
}
