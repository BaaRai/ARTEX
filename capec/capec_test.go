package capec

import (
	"fmt"
	"strconv"
	"testing"
)

func TestCatalogLoad(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "3.9" {
		t.Fatalf("version = %s", c.Version)
	}
	for key, want := range map[string]int{
		"patterns": 615, "active_patterns": 559, "categories": 78,
		"views": 13, "external_references": 440,
	} {
		if got := c.Stats[key]; fmt.Sprint(got) != strconv.Itoa(want) {
			t.Fatalf("%s = %v, want %d", key, got, want)
		}
	}
	o, ok := c.Get("CAPEC-66")
	if !ok || o.Name != "SQL Injection" || o.Kind != KindPattern {
		t.Fatalf("unexpected pattern: %+v", o)
	}
	if len(o.Weaknesses) == 0 || o.Weaknesses[0] != "CWE-89" {
		t.Fatalf("unexpected weaknesses: %v", o.Weaknesses)
	}
}

func TestCatalogSearchCategoriesViewsAndRelationships(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	rows := c.Search(SearchQuery{ExternalID: "CAPEC-66", Limit: 10})
	if len(rows) != 1 || rows[0].ExternalID != "CAPEC-66" {
		t.Fatalf("search = %+v", rows)
	}
	rows = c.Search(SearchQuery{Text: "sql injection", Kind: KindPattern, Limit: 5})
	if len(rows) == 0 {
		t.Fatal("SQL injection search returned no patterns")
	}
	rows = c.Search(SearchQuery{AttackID: "T1574.010", Kind: KindPattern, Limit: 5})
	if len(rows) == 0 {
		t.Fatal("ATT&CK taxonomy search returned no patterns")
	}
	if len(c.ByKind(KindCategory, 0)) != 78 || len(c.ByKind(KindView, 0)) != 13 {
		t.Fatal("unexpected category or view counts")
	}
	view, ok := c.Get("CAPEC-VIEW-703")
	if !ok || len(view.Members) == 0 {
		t.Fatalf("unexpected ICS view: %+v", view)
	}
	related := c.Related("CAPEC-1", "")
	if len(related) == 0 {
		t.Fatal("expected relationships for CAPEC-1")
	}
}

func TestMappingCoverageAndCapabilities(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	m := &Mapping{PatternID: "66", Source: "manual"}
	if err := NormalizeMapping(m); err != nil {
		t.Fatal(err)
	}
	if m.PatternID != "CAPEC-66" {
		t.Fatalf("pattern_id = %s", m.PatternID)
	}
	if !c.EnrichMapping(m) || m.PatternName != "SQL Injection" {
		t.Fatalf("enrichment failed: %+v", m)
	}
	report := c.Coverage([]Mapping{*m})
	if len(report.Rows) != 1 || report.Rows[0].PatternID != "CAPEC-66" {
		t.Fatalf("coverage = %+v", report)
	}
	caps := c.Capabilities()
	if len(caps) != 615 {
		t.Fatalf("capabilities = %d", len(caps))
	}
	if err := NormalizeMapping(&Mapping{EntityType: "bogus", PatternID: "CAPEC-66"}); err == nil {
		t.Fatal("expected unsupported entity_type error")
	}
	if _, err := NormalizePatternID("CAPEC-VIEW-703"); err == nil {
		t.Fatal("expected view ID to be rejected")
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
		"mitre_capec_catalog", "mitre_capec_search", "mitre_capec_object", "mitre_capec_patterns",
		"mitre_capec_categories", "mitre_capec_views", "mitre_capec_related", "mitre_capec_coverage",
		"mitre_capec_capabilities", "mitre_capec_map", "mitre_capec_unmap",
	} {
		if !got[name] {
			t.Fatalf("missing tool %s", name)
		}
	}
	if len(ToolMetas()) != len(e.Tools()) {
		t.Fatal("tool metadata count mismatch")
	}
}
