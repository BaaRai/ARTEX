package emb3d

import (
	"testing"
)

func TestLoadCatalogCountsAndLinks(t *testing.T) {
	c := loadOrSkip(t)
	for kind, count := range map[string]int{"property": 59, "threat": 81, "mitigation": 89, "identity": 1} {
		if got, _ := c.Stats[kind].(int); got != count {
			t.Errorf("kind %s: got %v want %d", kind, c.Stats[kind], count)
		}
	}
	if got, _ := c.Stats["relationships"].(int); got != 343 {
		t.Errorf("relationships: got %v want 343", c.Stats["relationships"])
	}
	for _, tc := range []struct {
		id, wantKind, wantURL string
	}{
		{"PID-311", "property", "https://emb3d.mitre.org/properties-list/#pid-311"},
		{"TID-101", "threat", "https://emb3d.mitre.org/threats/TID-101.html"},
		{"MID-001", "mitigation", "https://emb3d.mitre.org/mitigations/MID-001.html"},
	} {
		o, ok := c.Get(tc.id)
		if !ok {
			t.Fatalf("object %s not found", tc.id)
		}
		if string(o.Kind) != tc.wantKind || o.URL != tc.wantURL {
			t.Errorf("object %s = kind %s url %s, want %s %s", tc.id, o.Kind, o.URL, tc.wantKind, tc.wantURL)
		}
	}
	if len(c.ByKind(KindProperty)) != 59 || len(c.ByKind(KindThreat)) != 81 || len(c.ByKind(KindMitigation)) != 89 {
		t.Fatalf("ByKind counts: %+v", c.Stats)
	}
}

func TestCatalogRelationshipsAndAssess(t *testing.T) {
	c := loadOrSkip(t)
	mitigations := c.MitigationsForThreat("TID-101")
	if len(mitigations) == 0 {
		t.Fatal("TID-101 has no mitigations")
	}
	props := c.PropertiesForThreat("TID-101")
	if len(props) == 0 {
		t.Fatal("TID-101 has no properties")
	}
	closure := c.PropertyClosure([]string{"PID-311"})
	if len(closure) < 1 {
		t.Fatal("PID-311 closure is empty")
	}
	report := c.Assess([]string{"PID-311"}, nil)
	if len(report.Properties) == 0 || len(report.Threats) == 0 {
		t.Fatalf("assess is empty: %+v", report.Summary)
	}
	if report.Summary["properties"] != len(report.Properties) || report.Summary["threats"] != len(report.Threats) {
		t.Fatalf("summary mismatch: %+v", report.Summary)
	}
}

func TestInferProperties(t *testing.T) {
	c := loadOrSkip(t)
	got := c.InferProperties(AssetInput{
		Type: "app", URL: "https://shop.example.test", Technologies: []string{"Java"},
		Auth:  []map[string]any{{"type": "password"}},
		Extra: map[string]any{"mitre_emb3d_properties": []any{"PID-312"}},
	})
	want := map[string]bool{"PID-311": false, "PID-312": false, "PID-41": false, "PID-332": false}
	for _, item := range got {
		if _, ok := want[item.ID]; ok {
			want[item.ID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Errorf("missing inferred property %s in %+v", id, got)
		}
	}
}

func TestNormalizeMapping(t *testing.T) {
	m := &Mapping{EntityType: "Finding", EntityID: 7, ObjectID: "pid-311", Status: "Observed", Confidence: 2}
	if err := NormalizeMapping(m); err != nil {
		t.Fatal(err)
	}
	if m.EntityType != "finding" || m.ObjectID != "PID-311" || m.ObjectKind != KindProperty || m.Status != "observed" || m.Confidence != 1 {
		t.Fatalf("normalize = %+v", m)
	}
	if err := NormalizeMapping(&Mapping{ObjectID: "PID-1", EntityType: "nope"}); err == nil {
		t.Error("want invalid entity_type error")
	}
	if err := NormalizeMapping(&Mapping{ObjectID: "PID-1", EntityType: "finding", Status: "bogus"}); err == nil {
		t.Error("want invalid status error")
	}
}

func TestToolMetas(t *testing.T) {
	metas := ToolMetas()
	want := map[string]bool{
		"mitre_emb3d_catalog": false, "mitre_emb3d_search": false, "mitre_emb3d_object": false, "mitre_emb3d_threats": false,
		"mitre_emb3d_mitigations": false, "mitre_emb3d_assess": false, "mitre_emb3d_capabilities": false,
		"mitre_emb3d_profile_save": false, "mitre_emb3d_profiles": false, "mitre_emb3d_profile_delete": false,
		"mitre_emb3d_map": false, "mitre_emb3d_unmap": false,
	}
	for _, meta := range metas {
		if _, ok := want[meta.Name]; ok {
			want[meta.Name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("missing tool %s", name)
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
