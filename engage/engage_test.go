package engage

import (
	"strings"
	"testing"
)

func TestLoadCatalog(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "1.0" || c.LastUpdated != "2024-03-28" {
		t.Fatalf("unexpected provenance: %q %q", c.Version, c.LastUpdated)
	}
	for key, want := range map[string]int{
		"goals": 5, "approaches": 9, "activities": 31, "vulnerabilities": 29,
		"attack_techniques": 188, "attack_tactics": 14, "attack_mappings": 793,
		"references": 60, "reference_rows": 67, "goal_approach_mappings": 9,
		"approach_activity_mappings": 51,
	} {
		if got := c.Stats[key]; got != want {
			t.Fatalf("stats[%s] = %v, want %d", key, got, want)
		}
	}
	if len(c.Objects) != 5+9+31+29+188+14+60 {
		t.Fatalf("object count = %d", len(c.Objects))
	}
	if len(c.Relationships) == 0 {
		t.Fatal("expected relationships")
	}
}

func TestGetSearchAndMappings(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	o, ok := c.Get("EAC0005")
	if !ok || o.Kind != KindActivity || o.Name != "Lures" {
		t.Fatalf("unexpected activity: %+v", o)
	}
	goal, ok := c.Get("EGO0001")
	if !ok || !containsFold(goal.Approaches, "EAP0001") {
		t.Fatalf("unexpected goal: %+v", goal)
	}
	results := c.Search(SearchQuery{Text: "lure", Kind: KindActivity, Limit: 10})
	if len(results) == 0 {
		t.Fatal("expected search results")
	}
	attackRows := c.AttackMappingsFor("T1003")
	if len(attackRows) == 0 || attackRows[0].AttackID != "T1003" {
		t.Fatalf("unexpected attack mappings: %+v", attackRows)
	}
	related, relationships := c.Related("EAC0005")
	if len(related) == 0 || len(relationships) == 0 {
		t.Fatal("expected related objects and relationships")
	}
	matrix := c.Matrix()
	goals, ok := matrix["goals"].([]map[string]any)
	if !ok || len(goals) != 5 {
		t.Fatalf("unexpected matrix: %v", matrix["goals"])
	}
}

func TestMappingsCoverageAndCapabilities(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	mapping := &Mapping{TaskID: 1, EntityType: "finding", EntityID: 7, ActivityID: "EAC0005", Source: "manual"}
	if err := NormalizeMapping(mapping); err != nil {
		t.Fatal(err)
	}
	c.EnrichMapping(mapping)
	if mapping.ActivityName != "Lures" || len(mapping.GoalIDs) == 0 {
		t.Fatalf("unexpected enriched mapping: %+v", mapping)
	}
	report := c.Coverage([]Mapping{*mapping})
	if len(report.Rows) != 1 || report.Rows[0].ActivityID != "EAC0005" {
		t.Fatalf("unexpected coverage: %+v", report.Rows)
	}
	layer := Layer(c, "test", []Mapping{*mapping})
	if layer["domain"] != "Engage" || layer["name"] != "test" {
		t.Fatalf("unexpected layer: %v", layer)
	}
	caps := c.Capabilities()
	if len(caps) != 31 {
		t.Fatalf("capability count = %d", len(caps))
	}
	if caps[0].Status != "manual" || caps[0].Mode != "planning" {
		t.Fatalf("unexpected capability: %+v", caps[0])
	}
}

func TestToolMetas(t *testing.T) {
	metas := ToolMetas()
	if len(metas) != 18 {
		t.Fatalf("tool count = %d", len(metas))
	}
	want := []string{
		"mitre_engage_catalog", "mitre_engage_search", "mitre_engage_object", "mitre_engage_goals", "mitre_engage_approaches",
		"mitre_engage_activities", "mitre_engage_vulnerabilities", "mitre_engage_attack_mappings", "mitre_engage_references",
		"mitre_engage_matrix", "mitre_engage_coverage", "mitre_engage_layer", "mitre_engage_capabilities",
		"mitre_engage_profile_save", "mitre_engage_profiles", "mitre_engage_profile_delete", "mitre_engage_map", "mitre_engage_unmap",
	}
	got := map[string]bool{}
	for _, meta := range metas {
		got[meta.Name] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Fatalf("missing tool %s", name)
		}
	}
	if !strings.Contains(metas[0].Desc, "Engage") {
		t.Fatalf("unexpected tool description: %s", metas[0].Desc)
	}
}
