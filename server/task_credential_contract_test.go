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
