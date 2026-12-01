package mitreattack

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

type memoryStore struct {
	mu   sync.Mutex
	rows []Mapping
	next int64
}

func (s *memoryStore) SaveMapping(m *Mapping) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	m.ID = s.next
	copy := *m
	s.rows = append(s.rows, copy)
	return m.ID, nil
}

func (s *memoryStore) DeleteMapping(id, taskID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Mapping
	for _, row := range s.rows {
		if row.ID != id {
			out = append(out, row)
		}
	}
	s.rows = out
	return nil
}

func (s *memoryStore) ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]Mapping, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Mapping
	for _, row := range s.rows {
		if entityType != "" && row.EntityType != entityType {
			continue
		}
		if entityID > 0 && row.EntityID != entityID {
			continue
		}
		if techniqueID != "" && !strings.EqualFold(row.TechniqueID, techniqueID) {
			continue
		}
		out = append(out, row)
	}
	return out, nil
}

func testEngine(t *testing.T) *Engine {
	t.Helper()
	c := loadOrSkip(t)
	return NewWithCatalog(c, &memoryStore{})
}

func TestLoadCatalogAllDomains(t *testing.T) {
	c := loadOrSkip(t)
	counts := map[Domain]int{}
	for _, o := range c.Objects {
		if o.Kind == KindTechnique {
			counts[o.Domain]++
		}
	}
	for _, d := range []Domain{DomainEnterprise, DomainMobile, DomainICS} {
		if counts[d] == 0 {
			t.Fatalf("domain %s has no techniques", d)
		}
	}
	if len(c.Relationships) < 1000 {
		t.Fatalf("relationships = %d", len(c.Relationships))
	}
	analytics := c.ByKind(KindAnalytic, DomainEnterprise)
	if len(analytics) < 1000 {
		t.Fatalf("enterprise analytics = %d", len(analytics))
	}
	strategies := c.ByKind(KindDetectionStrategy, DomainEnterprise)
	if len(strategies) < 500 {
		t.Fatalf("enterprise detection strategies = %d", len(strategies))
	}
	for _, strategy := range strategies {
		if len(strategy.AnalyticRefs) == 0 {
			continue
		}
		if len(c.Related(strategy.ID, "uses-analytic")) == 0 {
			t.Fatalf("detection strategy %s has no analytic relationships", strategy.ID)
		}
		break
	}
	if len(c.Search(SearchQuery{Domain: DomainEnterprise, Kind: KindAnalytic, Limit: 5})) == 0 {
		t.Fatal("expected analytic search results")
	}
}

func TestICSMatrixAndAssets(t *testing.T) {
	c := loadOrSkip(t)
	assets := c.ByKind(KindAsset, DomainICS)
	if len(assets) != 18 {
		t.Fatalf("ICS assets = %d, want 18", len(assets))
	}
	matrix := c.Matrix(DomainICS)
	tactics, ok := matrix["tactics"].([]map[string]any)
	if !ok || len(tactics) != 12 {
		t.Fatalf("ICS matrix tactics = %v", matrix["tactics"])
	}
	techniques := 0
	for _, row := range tactics {
		tactic := row["tactic"].(Object)
		if tactic.Domain != DomainICS || tactic.Kind != KindTactic {
			t.Fatalf("unexpected matrix tactic: %+v", tactic)
		}
		techniques += len(row["techniques"].([]map[string]any))
	}
	if techniques < 80 {
		t.Fatalf("ICS matrix techniques = %d", techniques)
	}
	if len(c.Search(SearchQuery{Domain: DomainICS, Kind: KindAsset, Limit: 5})) == 0 {
		t.Fatal("expected ICS asset search results")
	}
}

func TestToolMetasIncludeMatrix(t *testing.T) {
	found := false
	for _, meta := range ToolMetas() {
		if meta.Name == "mitre_attack_matrix" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("missing mitre_attack_matrix tool metadata")
	}
}

func TestGetTechniqueAndParent(t *testing.T) {
	c := loadOrSkip(t)
	o, ok := c.Get("T1059.001")
	if !ok || o.Kind != KindTechnique || !o.Subtechnique {
		t.Fatalf("T1059.001 = %+v, ok=%v", o, ok)
	}
	if o.ParentExternalID != "T1059" {
		t.Fatalf("parent = %q, want T1059", o.ParentExternalID)
	}
}

func TestSearchCoverageNavigatorAndCapabilities(t *testing.T) {
	e := testEngine(t)
	results := e.Catalog.Search(SearchQuery{Text: "PowerShell", Kind: KindTechnique, Domain: DomainEnterprise, Limit: 10})
	if len(results) == 0 {
		t.Fatal("expected PowerShell technique results")
	}
	mapping := &Mapping{TaskID: 7, EntityType: "finding", EntityID: 11, TechniqueID: "T1059.001", Source: "manual", Confidence: 0.9}
	_ = NormalizeMapping(mapping)
	e.Catalog.EnrichMapping(mapping)
	if _, err := e.Store.SaveMapping(mapping); err != nil {
		t.Fatal(err)
	}
	mappings, err := e.Store.ListMappings(7, "", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	report := e.Catalog.Coverage(mappings)
	if len(report.Rows) == 0 {
		t.Fatal("expected coverage rows")
	}
	layer := NavigatorLayer(e.Catalog, "test", DomainEnterprise, mappings)
	if layer["domain"] != "enterprise-attack" {
		t.Fatalf("layer domain = %v", layer["domain"])
	}
	techniques, _ := layer["techniques"].([]map[string]any)
	if len(techniques) == 0 {
		t.Fatal("expected Navigator techniques")
	}
	caps := e.Catalog.Capabilities("")
	if len(caps) == 0 {
		t.Fatal("expected capabilities for every technique")
	}
	for _, cap := range caps {
		if cap.Mode != "evidence-mapping" || len(cap.Guardrails) == 0 {
			t.Fatalf("unsafe capability descriptor: %+v", cap)
		}
	}
}

func TestToolMapRequiresConfirmation(t *testing.T) {
	e := testEngine(t)
	var toolName string
	for _, tool := range e.Tools() {
		if tool.Name() == "mitre_attack_map" {
			toolName = tool.Name()
			raw := json.RawMessage(`{"task_id":9,"entity_type":"finding","entity_id":3,"technique_id":"T1059.001","evidence":"captured command"}`)
			res, err := tool.Call(context.Background(), raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(res.Flatten(), "confirm=true") {
				t.Fatalf("expected confirmation preview, got %s", res.Flatten())
			}
			raw = json.RawMessage(`{"task_id":9,"entity_type":"finding","entity_id":3,"technique_id":"T1059.001","confirm":true}`)
			res, err = tool.Call(context.Background(), raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(res.Flatten(), "T1059.001") {
				t.Fatalf("expected persisted mapping, got %s", res.Flatten())
			}
			break
		}
	}
	if toolName == "" {
		t.Fatal("mitre_attack_map tool missing")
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
