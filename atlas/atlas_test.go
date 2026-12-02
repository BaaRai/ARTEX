package atlas

import (
	"testing"
)

func TestCatalogLoad(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "2026.10" {
		t.Fatalf("version = %s", c.Version)
	}
	if got := c.Stats["objects"]; got != 442 {
		t.Fatalf("objects = %v, want 442", got)
	}
	if got := c.Stats["relationships"]; got != 1429 {
		t.Fatalf("relationships = %v, want 1429", got)
	}
	if got := c.Stats[string(KindTechnique)]; got != 221 {
		t.Fatalf("techniques = %v, want 221", got)
	}
	if got := c.Stats[string(KindTactic)]; got != 16 {
		t.Fatalf("tactics = %v, want 16", got)
	}
	if got := c.Stats[string(KindMitigation)]; got != 44 {
		t.Fatalf("mitigations = %v, want 44", got)
	}
	if got := c.Stats[string(KindCaseStudy)]; got != 77 {
		t.Fatalf("case studies = %v, want 77", got)
	}
	o, ok := c.Get("AML.T0000")
	if !ok || o.Name != "Search Open Technical Databases" || o.Kind != KindTechnique {
		t.Fatalf("unexpected technique: %+v", o)
	}
	sub, ok := c.Get("AML.T0000.000")
	if !ok || !sub.Subtechnique || sub.ParentExternalID != "AML.T0000" {
		t.Fatalf("unexpected sub-technique: %+v", sub)
	}
}

func TestCatalogSearchAndRelationships(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	rows := c.Search(SearchQuery{ExternalID: "AML.T0000", Limit: 10})
	if len(rows) != 1 || rows[0].ExternalID != "AML.T0000" {
		t.Fatalf("search = %+v", rows)
	}
	rows = c.Search(SearchQuery{Text: "prompt injection", Kind: KindTechnique, Limit: 5})
	if len(rows) == 0 {
		t.Fatal("prompt injection search returned no techniques")
	}
	if len(c.Tactics()) != 16 || len(c.Mitigations()) != 44 || len(c.CaseStudies()) != 77 {
		t.Fatalf("unexpected helper counts: tactics=%d mitigations=%d case studies=%d",
			len(c.Tactics()), len(c.Mitigations()), len(c.CaseStudies()))
	}
}

func TestMappingCoverageNavigatorAndCapabilities(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	m := &Mapping{TechniqueID: "AML.T0000", Source: "manual"}
	if err := NormalizeMapping(m); err != nil {
		t.Fatal(err)
	}
	c.EnrichMapping(m)
	if m.TechniqueName != "Search Open Technical Databases" {
		t.Fatalf("technique_name = %s", m.TechniqueName)
	}
	report := c.Coverage([]Mapping{*m})
	if len(report.Rows) == 0 || report.Rows[0].TechniqueID != "AML.T0000" {
		t.Fatalf("coverage = %+v", report)
	}
	layer := NavigatorLayer(c, "test", []Mapping{*m})
	if layer["domain"] != "ATLAS" {
		t.Fatalf("layer domain = %v", layer["domain"])
	}
	caps := c.Capabilities()
	if len(caps) != 221 || caps[0].Mode != "catalogued" || caps[0].Status != "manual" {
		t.Fatalf("unexpected capabilities: count=%d first=%+v", len(caps), caps[0])
	}
	if err := NormalizeMapping(&Mapping{EntityType: "bogus", TechniqueID: "AML.T0000"}); err == nil {
		t.Fatal("expected unsupported entity_type error")
	}
}

func TestEngineTools(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	e := NewWithCatalog(c, nil)
	got := map[string]bool{}
	for _, tool := range e.Tools() {
		got[tool.Name()] = true
	}
	for _, name := range []string{
		"mitre_atlas_catalog", "mitre_atlas_search", "mitre_atlas_object", "mitre_atlas_tactics", "mitre_atlas_techniques",
		"mitre_atlas_mitigations", "mitre_atlas_case_studies", "mitre_atlas_coverage", "mitre_atlas_navigator",
		"mitre_atlas_capabilities", "mitre_atlas_profile_save", "mitre_atlas_profiles", "mitre_atlas_profile_delete",
		"mitre_atlas_map", "mitre_atlas_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing tool %s", name)
		}
	}
}
