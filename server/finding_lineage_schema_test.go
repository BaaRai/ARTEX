package server

import (
	"encoding/json"
	"strings"
	"testing"
)

// Wave 22: the report_finding schema stored for existing databases must
// advertise fact_ids after the idempotent seed upgrade runs (SeedTool is
// first-insert only, so without the upgrade path older installs never see it).
func TestReportFindingSchemaAdvertisesFactIDs(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	s.seedFindingEvidenceSchema()
	tool, err := s.m.pg.GetTool("report_finding")
	if err != nil || tool == nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["fact_ids"]) == 0 {
		t.Fatalf("report_finding schema missing fact_ids: %+v", schema.Properties)
	}
}

// An install upgraded from before the canary wave stores report_finding without
// the canary property and with the old four-role traffic_refs enum. The seed
// upgrade must add both (once, however often it runs).
func TestReportFindingSchemaUpgradesCanaryAndSiblingRole(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	old, err := pg.GetTool("report_finding")
	if err != nil || old == nil {
		t.Fatal("missing report_finding", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
	})
	var stored map[string]any
	if err := json.Unmarshal(old.Schema, &stored); err != nil {
		t.Fatal(err)
	}
	props := stored["properties"].(map[string]any)
	delete(props, "canary")
	role := props["traffic_refs"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["role"].(map[string]any)
	role["enum"] = []string{"baseline", "proof", "verification", "supporting"}
	legacy, _ := json.Marshal(stored)
	bindings, _ := json.Marshal(old.Agents)
	if err := pg.UpdateTool("report_finding", old.Description, legacy, bindings, old.Enabled); err != nil {
		t.Fatal(err)
	}

	for range 2 { // idempotent
		s.seedFindingEvidenceSchema()
	}
	tool, err := pg.GetTool("report_finding")
	if err != nil || tool == nil {
		t.Fatal(err)
	}
	var got struct {
		Properties struct {
			Canary      json.RawMessage `json:"canary"`
			TrafficRefs struct {
				Items struct {
					Properties struct {
						Role struct {
							Enum []string `json:"enum"`
						} `json:"role"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"traffic_refs"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(tool.Schema, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Properties.Canary) == 0 {
		t.Fatalf("upgrade did not add canary: %s", tool.Schema)
	}
	enum := got.Properties.TrafficRefs.Items.Properties.Role.Enum
	if strings.Join(enum, ",") != "baseline,proof,verification,supporting,sibling" {
		t.Fatalf("role enum = %v; want the old roles plus sibling exactly once", enum)
	}
}
