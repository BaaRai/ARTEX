package server

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// PG: a database seeded before mainagent received the task-credential tools
// gets both bindings backfilled once, while a later operator unbind is kept.
func TestMainAgentTaskCredentialBindingBackfill(t *testing.T) {
	pg := openToolsPG(t)
	const flag = "task_credential_mainagent_binding_v1"
	keys := []string{"save_task_credential", "list_task_credentials"}

	type original struct {
		tool   *db.Tool
		agents json.RawMessage
	}
	var saved []original
	for _, key := range keys {
		if err := pg.SeedTool(key, "test "+key, json.RawMessage(`{}`), json.RawMessage(`["worker","pentest"]`)); err != nil {
			t.Fatal(err)
		}
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("get %s: %v", key, err)
		}
		agents, err := json.Marshal(row.Agents)
		if err != nil {
			t.Fatal(err)
		}
		saved = append(saved, original{tool: row, agents: agents})
		if err := pg.UpdateTool(row.Key, row.Description, row.Schema, json.RawMessage(`["worker","pentest"]`), row.Enabled); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, o := range saved {
			_ = pg.UpdateTool(o.tool.Key, o.tool.Description, o.tool.Schema, o.agents, o.tool.Enabled)
		}
		_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, flag)
	})
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg}}
	s.seedMainAgentTaskCredentialBindings()
	for _, key := range keys {
		row, err := pg.GetTool(key)
		if err != nil || row == nil {
			t.Fatalf("get %s after backfill: %v", key, err)
		}
		if !slices.Contains(row.Agents, "mainagent") {
			t.Fatalf("%s agents after backfill = %v, want mainagent", key, row.Agents)
		}
	}
	if v, _, _ := pg.GetSetting(flag); v != "true" {
		t.Fatalf("%s = %q, want true", flag, v)
	}

	// Simulate the operator removing mainagent after the one-time backfill; a
	// later startup must not override that choice.
	row, err := pg.GetTool("save_task_credential")
	if err != nil || row == nil {
		t.Fatal(err)
	}
	agents, _ := json.Marshal(row.Agents)
	if err := pg.UpdateTool(row.Key, row.Description, row.Schema, agents, row.Enabled); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tools SET agents = agents - 'mainagent' WHERE key=$1`, row.Key); err != nil {
		t.Fatal(err)
	}
	s.seedMainAgentTaskCredentialBindings()
	row, err = pg.GetTool("save_task_credential")
	if err != nil || row == nil {
		t.Fatal(err)
	}
	if slices.Contains(row.Agents, "mainagent") {
		t.Fatal("one-time backfill re-added mainagent after an operator unbind")
	}
}
