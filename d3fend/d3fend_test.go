package d3fend

import "testing"

func TestCatalogLoad(t *testing.T) {
	c := loadOrSkip(t)
	if c.Version != "1.6.0" {
		t.Fatalf("version = %q", c.Version)
	}
	if len(c.Objects) < 5000 {
		t.Fatalf("objects = %d", len(c.Objects))
	}
	harden, ok := c.Get("Harden")
	if !ok || harden.Kind != KindTactic {
		t.Fatalf("Harden = %+v, %v", harden, ok)
	}
	credential, ok := c.Get("D3-CH")
	if !ok || credential.Kind != KindTechnique {
		t.Fatalf("D3-CH = %+v, %v", credential, ok)
	}
	attack, ok := c.Get("T1003.005")
	if !ok || attack.Kind != KindOffensive {
		t.Fatalf("T1003.005 = %+v, %v", attack, ok)
	}
	if len(c.Relationships) == 0 {
		t.Fatal("no relationships")
	}
	if len(c.Mappings) == 0 {
		t.Fatal("no mappings")
	}
	t.Logf("objects=%d relationships=%d mappings=%d stats=%v", len(c.Objects), len(c.Relationships), len(c.Mappings), c.Stats)
}

func TestCountermeasuresAndAssessment(t *testing.T) {
	c := loadOrSkip(t)
	candidates := c.CountermeasuresForAttack("T1003.005", 25)
	if len(candidates) == 0 {
		t.Fatal("no countermeasures for T1003.005")
	}
	found := false
	for _, candidate := range candidates {
		if candidate.Object.ID == "D3-CH" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("D3-CH not in candidates: %+v", candidates)
	}
	report := c.Assess(AssessmentInput{AttackID: "T1003.005", Limit: 10}, nil)
	if len(report.Candidates) == 0 || report.Summary["candidates"] == 0 {
		t.Fatalf("empty assessment: %+v", report)
	}
}

func TestNormalizeProfile(t *testing.T) {
	p := &Profile{Objects: []string{"D3-CH", "D3-CH", ""}}
	if err := NormalizeProfile(p); err != nil {
		t.Fatalf("NormalizeProfile: %v", err)
	}
	if len(p.Objects) != 1 || p.Objects[0] != "D3-CH" {
		t.Fatalf("objects = %v", p.Objects)
	}
}

func TestNormalizeMapping(t *testing.T) {
	m := &Mapping{ObjectID: "D3-CH"}
	if err := NormalizeMapping(m); err != nil {
		t.Fatalf("NormalizeMapping: %v", err)
	}
	if m.ObjectKind != KindOther {
		t.Fatalf("object_kind = %q", m.ObjectKind)
	}
	c := loadOrSkip(t)
	c.EnrichMapping(m)
	if m.ObjectKind != KindTechnique || m.ObjectName == "" {
		t.Fatalf("enriched mapping = %+v", m)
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
