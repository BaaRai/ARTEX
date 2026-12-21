package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestUpgradeCredentialToolContract(t *testing.T) {
	var save, list agent.ToolSeed
	for _, sd := range agent.BuiltinToolSeeds() {
		switch sd.Key {
		case "save_task_credential":
			save = sd
		case "list_task_credentials":
			list = sd
		}
	}
	if save.Key == "" || save.Desc == oldSaveTaskCredentialDescription || !containsRecovered(save.Schema) {
		t.Fatalf("save seed is missing the new contract: %#v", save.Desc)
	}
	if list.Key == "" || list.Desc == oldListTaskCredentialsDescription {
		t.Fatal("list seed is still the old description")
	}

	oldSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"domain":   map[string]any{"type": "string", "description": "operator rewrote this"},
			"password": map[string]any{"type": "string", "description": "the exact password that was set — required"},
		},
		"required": []any{"domain", "username", "password"},
	}
	raw, err := json.Marshal(oldSchema)
	if err != nil {
		t.Fatal(err)
	}

	desc, schema, changed, err := upgradeCredentialToolContract(oldSaveTaskCredentialDescription, raw, oldSaveTaskCredentialDescription, save.Desc, save.Schema, true)
	if err != nil || !changed || desc != save.Desc {
		t.Fatalf("old save row: desc=%q changed=%v err=%v", desc, changed, err)
	}
	assertRecoveredAdded(t, schema, "operator rewrote this")

	desc, schema, changed, err = upgradeCredentialToolContract("operator description", raw, oldSaveTaskCredentialDescription, save.Desc, save.Schema, true)
	if err != nil || !changed || desc != "operator description" {
		t.Fatalf("operator description overwritten: %q changed=%v err=%v", desc, changed, err)
	}
	assertRecoveredAdded(t, schema, "operator rewrote this")

	withField := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"domain":    map[string]any{"type": "string", "description": "kept"},
			"recovered": map[string]any{"type": "boolean", "description": "operator field text"},
		},
	}
	withRaw, _ := json.Marshal(withField)
	desc, schema, changed, err = upgradeCredentialToolContract("operator description", withRaw, oldSaveTaskCredentialDescription, save.Desc, save.Schema, true)
	if err != nil || changed || desc != "operator description" || string(schema) != string(withRaw) {
		t.Fatalf("row that already has recovered was rewritten: changed=%v desc=%q", changed, desc)
	}

	desc, schema, changed, err = upgradeCredentialToolContract(save.Desc, withRaw, oldSaveTaskCredentialDescription, save.Desc, save.Schema, true)
	if err != nil || changed {
		t.Fatalf("current description was marked changed: %v %v", changed, err)
	}

	desc, schema, changed, err = upgradeCredentialToolContract(oldListTaskCredentialsDescription, raw, oldListTaskCredentialsDescription, list.Desc, list.Schema, false)
	if err != nil || !changed || desc != list.Desc || string(schema) != string(raw) {
		t.Fatalf("list description: %q changed=%v schema changed=%v err=%v", desc, changed, string(schema) != string(raw), err)
	}
	desc, _, changed, err = upgradeCredentialToolContract("operator list", raw, oldListTaskCredentialsDescription, list.Desc, list.Schema, false)
	if err != nil || changed || desc != "operator list" {
		t.Fatalf("operator list description overwritten: %q changed=%v", desc, changed)
	}
}

func TestApplyCredentialToolContractRepairsStaleCatalogRow(t *testing.T) {
	seeds := credentialToolContractSeeds()
	row := &db.Tool{
		Key:         "save_task_credential",
		System:      true,
		Kind:        "builtin",
		Description: oldSaveTaskCredentialDescription,
		Schema: json.RawMessage(`{
			"type":"object",
			"properties":{"domain":{"type":"string"},"username":{"type":"string"},"password":{"type":"string"}},
			"required":["domain","username","password"]
		}`),
	}
	applyCredentialToolContract(row, seeds)
	if row.Description == oldSaveTaskCredentialDescription {
		t.Fatal("stale description survived resolution")
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["recovered"]; !ok {
		t.Fatalf("stale schema survived resolution: %s", row.Schema)
	}
	req, _ := schema["required"].([]any)
	if len(req) != 3 || req[2] != "password" {
		t.Fatalf("required fields changed: %#v", schema["required"])
	}
}

func containsRecovered(schema map[string]any) bool {
	props, _ := schema["properties"].(map[string]any)
	_, ok := props["recovered"]
	return ok
}

func assertRecoveredAdded(t *testing.T, schema json.RawMessage, domainDesc string) {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(schema, &decoded); err != nil {
		t.Fatal(err)
	}
	props, _ := decoded["properties"].(map[string]any)
	recovered, _ := props["recovered"].(map[string]any)
	if recovered["type"] != "boolean" {
		t.Fatalf("recovered not added: %#v", props["recovered"])
	}
	domain, _ := props["domain"].(map[string]any)
	if domain["description"] != domainDesc {
		t.Fatalf("domain description changed: %#v", domain["description"])
	}
	req, _ := decoded["required"].([]any)
	if len(req) != 3 || req[0] != "domain" || req[2] != "password" {
		t.Fatalf("required changed: %#v", decoded["required"])
	}
}

func TestWriteCredentialToolContractCompareAndSwap(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	const key = "save_task_credential"
	original, err := pg.GetTool(key)
	if err != nil {
		t.Fatalf("read original tool: %v", err)
	}
	t.Cleanup(func() {
		if original == nil {
			if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, key); err != nil {
				t.Errorf("delete temporary tool: %v", err)
			}
			return
		}
		agents, err := json.Marshal(original.Agents)
		if err != nil {
			t.Errorf("marshal original tool agents: %v", err)
			return
		}
		schema := original.Schema
		if len(schema) == 0 {
			schema = json.RawMessage(`{}`)
		}
		execSpec := original.Exec
		if len(execSpec) == 0 {
			execSpec = json.RawMessage(`{}`)
		}
		if _, err := pg.Exec(`UPDATE tools
SET system=$2, description=$3, schema=$4::jsonb, agents=$5::jsonb, enabled=$6, kind=$7, exec=$8::jsonb, deferred=$9
WHERE key=$1`,
			key, original.System, original.Description, string(schema), string(agents), original.Enabled,
			original.Kind, string(execSpec), original.Deferred); err != nil {
			t.Errorf("restore original tool: %v", err)
		}
	})
	oldSchema := json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string"},"username":{"type":"string"}}}`)
	if err := pg.SeedTool(key, oldSaveTaskCredentialDescription, oldSchema, json.RawMessage(`[]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tools SET description=$2, schema=$3::jsonb, system=true, kind='builtin', enabled=true WHERE key=$1`,
		key, oldSaveTaskCredentialDescription, string(oldSchema)); err != nil {
		t.Fatal(err)
	}

	read, err := pg.GetTool(key)
	if err != nil || read == nil {
		t.Fatalf("read seeded tool: %v %v", read, err)
	}
	// An operator edit commits after the refresh read the row.
	const operatorDesc = "operator edited description"
	if _, err := pg.Exec(`UPDATE tools SET description=$2 WHERE key=$1`, key, operatorDesc); err != nil {
		t.Fatal(err)
	}
	newSchema := json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string"},"username":{"type":"string"},"recovered":{"type":"boolean"}}}`)
	applied, err := writeCredentialToolContract(pg, key, "seed description", newSchema, read)
	if err != nil {
		t.Fatal(err)
	}
	if applied {
		t.Fatal("stale snapshot overwrote the operator edit")
	}
	row, err := pg.GetTool(key)
	if err != nil || row == nil {
		t.Fatalf("read after stale write: %v %v", row, err)
	}
	if row.Description != operatorDesc {
		t.Fatalf("operator description lost: %q", row.Description)
	}
	var schema map[string]any
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["recovered"]; ok {
		t.Fatalf("stale schema overwrote the row: %s", row.Schema)
	}

	// A snapshot read after the edit applies the contract refresh.
	applied, err = writeCredentialToolContract(pg, key, "seed description", newSchema, row)
	if err != nil {
		t.Fatal(err)
	}
	if !applied {
		t.Fatal("fresh snapshot was not written")
	}
	final, err := pg.GetTool(key)
	if err != nil || final == nil {
		t.Fatalf("read after fresh write: %v %v", final, err)
	}
	if final.Description != "seed description" {
		t.Fatalf("fresh description not stored: %q", final.Description)
	}
	if err := json.Unmarshal(final.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ = schema["properties"].(map[string]any)
	if _, ok := props["recovered"]; !ok {
		t.Fatalf("fresh schema not stored: %s", final.Schema)
	}
}
