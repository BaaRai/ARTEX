package fight

import (
	"strings"
	"testing"
)

func TestCatalogLoad(t *testing.T) {
	c := loadOrSkip(t)
	if c.Version != Version {
		t.Fatalf("version = %q, want %q", c.Version, Version)
	}
	if got := c.Stats["objects"]; got != 488 {
		t.Fatalf("objects = %v, want 488", got)
	}
	if got := c.Stats["technique"]; got != 183 {
		t.Fatalf("techniques = %v, want 183", got)
	}
	if got := c.Stats["data-source"]; got != 169 {
		t.Fatalf("data sources = %v, want 169", got)
	}
	if got := c.Stats["tactic"]; got != 15 {
		t.Fatalf("tactics = %v, want 15", got)
	}
	if len(c.Relationships) == 0 {
		t.Fatal("expected relationships")
	}
}

func TestCatalogObjectsAndRelationships(t *testing.T) {
	c := loadOrSkip(t)
	o, ok := c.Get("FGT5004")
	if !ok || o.Kind != KindTechnique || o.Status != "Theoretical" {
		t.Fatalf("FGT5004 = %+v, ok=%v", o, ok)
	}
	child, ok := c.Get("FGT5004.001")
	if !ok || !child.Subtechnique || child.ParentID != "FGT5004" {
		t.Fatalf("subtechnique = %+v, ok=%v", child, ok)
	}
	addendum, ok := c.Get("FGT1014")
	if !ok || addendum.AttackID != "T1014" || len(addendum.Addendums) == 0 {
		t.Fatalf("addendum = %+v, ok=%v", addendum, ok)
	}
	if mitigations := c.MitigationsForTechnique("FGT5004"); len(mitigations) == 0 {
		t.Fatal("expected mitigations for FGT5004")
	}
	if dataSources := c.DataSourcesForTechnique("FGT1014"); len(dataSources) == 0 {
		t.Fatal("expected data sources for FGT1014")
	}
	if techniques := c.TechniquesForGroup("FGG5001"); len(techniques) == 0 {
		t.Fatal("expected techniques for FGG5001")
	}
	if techniques := c.TechniquesForCampaign("FGC5001"); len(techniques) == 0 {
		t.Fatal("expected techniques for FGC5001")
	}
	if results := c.Search(SearchQuery{Text: "FGT5004"}); len(results) == 0 {
		t.Fatal("expected search results")
	}
	if results := c.Search(SearchQuery{Tactic: "TA0001", Kind: KindTechnique}); len(results) == 0 {
		t.Fatal("expected tactic results")
	}
}

func TestCoverageNavigatorCapabilities(t *testing.T) {
	c := loadOrSkip(t)
	mappings := []Mapping{
		{TaskID: 1, EntityType: "finding", EntityID: 7, TechniqueID: "FGT5004", Source: "manual", Status: "observed", Confidence: 1},
	}
	c.EnrichMapping(&mappings[0])
	if mappings[0].TechniqueName == "" || len(mappings[0].TacticIDs) == 0 {
		t.Fatalf("mapping not enriched: %+v", mappings[0])
	}
	report := c.Coverage(mappings)
	if len(report.Rows) == 0 {
		t.Fatal("expected coverage rows")
	}
	layer := NavigatorLayer(c, "", mappings)
	if layer["domain"] != "FiGHT" {
		t.Fatalf("domain = %v", layer["domain"])
	}
	caps := c.Capabilities()
	if len(caps) != 183 {
		t.Fatalf("capabilities = %d, want 183", len(caps))
	}
	if caps[0].Mode != "catalogued" || caps[0].Status != "manual" {
		t.Fatalf("capability = %+v", caps[0])
	}
	if !strings.Contains(strings.Join(caps[0].Guardrails, " "), "confirm=true") {
		t.Fatal("expected confirm guardrail")
	}
}

func TestToolMetas(t *testing.T) {
	metas := ToolMetas()
	if len(metas) != 17 {
		t.Fatalf("tools = %d, want 17", len(metas))
	}
	names := map[string]bool{}
	for _, meta := range metas {
		names[meta.Name] = true
	}
	for _, want := range []string{"mitre_fight_catalog", "mitre_fight_search", "mitre_fight_object", "mitre_fight_coverage", "mitre_fight_navigator", "mitre_fight_map", "mitre_fight_unmap"} {
		if !names[want] {
			t.Fatalf("missing tool %s", want)
		}
	}
}

func loadOrSkip(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Skipf("MITRE dataset not cached/available: %v", err)
	}
	return c
}
