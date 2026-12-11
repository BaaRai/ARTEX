package server

import (
	"encoding/json"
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
