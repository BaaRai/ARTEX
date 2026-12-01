package mitreattack

import (
	"fmt"
	"sort"
	"strings"
)

type Mapping struct {
	ID            int64   `json:"id"`
	TaskID        int64   `json:"task_id"`
	EntityType    string  `json:"entity_type"`
	EntityID      int64   `json:"entity_id"`
	TechniqueID   string  `json:"technique_id"`
	TechniqueName string  `json:"technique_name,omitempty"`
	Domain        Domain  `json:"domain,omitempty"`
	Source        string  `json:"source"`
	Confidence    float64 `json:"confidence"`
	Evidence      string  `json:"evidence,omitempty"`
	Status        string  `json:"status"`
	CreatedAt     string  `json:"created_at,omitempty"`
}

type Store interface {
	SaveMapping(*Mapping) (int64, error)
	DeleteMapping(id, taskID int64) error
	ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]Mapping, error)
}

func NormalizeMapping(m *Mapping) error {
	if m == nil {
		return fmt.Errorf("mapping is nil")
	}
	m.EntityType = strings.ToLower(strings.TrimSpace(m.EntityType))
	if m.EntityType == "" {
		m.EntityType = "finding"
	}
	switch m.EntityType {
	case "finding", "fact", "goal", "intent", "asset", "task", "traffic", "qrt":
	default:
		return fmt.Errorf("unsupported entity_type %q", m.EntityType)
	}
	m.TechniqueID = strings.ToUpper(strings.TrimSpace(m.TechniqueID))
	if m.TechniqueID == "" {
		return fmt.Errorf("technique_id is required")
	}
	m.Source = strings.ToLower(strings.TrimSpace(m.Source))
	if m.Source == "" {
		m.Source = "manual"
	}
	m.Status = strings.ToLower(strings.TrimSpace(m.Status))
	if m.Status == "" {
		m.Status = "observed"
	}
	switch m.Status {
	case "observed", "planned", "mitigated", "false-positive":
	default:
		return fmt.Errorf("unsupported status %q", m.Status)
	}
	if m.Confidence < 0 {
		m.Confidence = 0
	}
	if m.Confidence > 1 {
		m.Confidence = 1
	}
	return nil
}

func (c *Catalog) EnrichMapping(m *Mapping) {
	if m == nil || c == nil {
		return
	}
	if o, ok := c.Get(m.TechniqueID); ok {
		m.TechniqueID = o.ExternalID
		m.TechniqueName = o.Name
		m.Domain = o.Domain
	}
}

type CoverageRow struct {
	Domain        Domain   `json:"domain"`
	TacticID      string   `json:"tactic_id"`
	TacticName    string   `json:"tactic_name"`
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name"`
	Subtechnique  bool     `json:"subtechnique,omitempty"`
	Mappings      int      `json:"mappings"`
	Sources       []string `json:"sources,omitempty"`
	Entities      []string `json:"entities,omitempty"`
}

type CoverageReport struct {
	Rows    []CoverageRow  `json:"rows"`
	Summary map[string]any `json:"summary"`
}

func (c *Catalog) Coverage(mappings []Mapping) CoverageReport {
	type key struct{ domain, tactic, technique string }
	rows := map[key]*CoverageRow{}
	for _, m := range mappings {
		o, ok := c.Get(m.TechniqueID)
		if !ok || o.Kind != KindTechnique {
			continue
		}
		tactics := o.TacticIDs
		if len(tactics) == 0 {
			tactics = []string{""}
		}
		for _, tacticID := range tactics {
			k := key{string(o.Domain), tacticID, o.ExternalID}
			row := rows[k]
			if row == nil {
				tacticName := tacticID
				if t, ok := c.Get(tacticID); ok {
					tacticName = t.Name
				}
				row = &CoverageRow{
					Domain: o.Domain, TacticID: tacticID, TacticName: tacticName,
					TechniqueID: o.ExternalID, TechniqueName: o.Name,
					Subtechnique: o.Subtechnique,
				}
				rows[k] = row
			}
			row.Mappings++
			row.Sources = appendUnique(row.Sources, m.Source)
			row.Entities = appendUnique(row.Entities, fmt.Sprintf("%s:%d", m.EntityType, m.EntityID))
		}
	}
	out := make([]CoverageRow, 0, len(rows))
	for _, row := range rows {
		sort.Strings(row.Sources)
		sort.Strings(row.Entities)
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		if out[i].TacticID != out[j].TacticID {
			return out[i].TacticID < out[j].TacticID
		}
		return out[i].TechniqueID < out[j].TechniqueID
	})
	byDomain := map[string]int{}
	byTactic := map[string]int{}
	for _, row := range out {
		byDomain[string(row.Domain)]++
		byTactic[row.TacticID]++
	}
	return CoverageReport{
		Rows: out,
		Summary: map[string]any{
			"mapped_technique_tactic_pairs": len(out),
			"by_domain":                     byDomain,
			"by_tactic":                     byTactic,
		},
	}
}

func appendUnique(in []string, value string) []string {
	if value == "" {
		return in
	}
	for _, v := range in {
		if v == value {
			return in
		}
	}
	return append(in, value)
}

func navigatorDomain(d Domain) string {
	switch d {
	case DomainEnterprise:
		return "enterprise-attack"
	case DomainMobile:
		return "mobile-attack"
	case DomainICS:
		return "ics-attack"
	default:
		return string(d)
	}
}

func NavigatorLayer(c *Catalog, name string, domain Domain, mappings []Mapping) map[string]any {
	if strings.TrimSpace(name) == "" {
		name = "ARTEX ATT&CK coverage"
	}
	report := c.Coverage(mappings)
	var techniques []map[string]any
	for _, row := range report.Rows {
		if domain != "" && row.Domain != domain {
			continue
		}
		score := row.Mappings * 25
		if score > 100 {
			score = 100
		}
		techniques = append(techniques, map[string]any{
			"techniqueID": row.TechniqueID,
			"tactic":      tacticShortname(c, row.TacticID),
			"color":       "",
			"comment":     fmt.Sprintf("ARTEX mappings: %d (%s)", row.Mappings, strings.Join(row.Sources, ", ")),
			"enabled":     true,
			"metadata":    []any{},
			"links":       []any{},
			"score":       score,
		})
	}
	if techniques == nil {
		techniques = []map[string]any{}
	}
	return map[string]any{
		"name":         name,
		"versions":     map[string]any{"attack": "17.1", "navigator": "5.1.0", "layer": "4.5"},
		"domain":       navigatorDomain(domain),
		"description":  "Generated by ARTEX from local ATT&CK mappings; scores reflect mapping count.",
		"filters":      map[string]any{"platforms": []any{}},
		"sorting":      0,
		"layout":       map[string]any{"layout": "side", "aggregate": "average", "showID": false},
		"hideDisabled": false,
		"techniques":   techniques,
		"gradient": map[string]any{
			"colors":   []string{"#ff6666", "#ffe766", "#8ec843"},
			"minValue": 0,
			"maxValue": 100,
		},
		"legendItems":                   []any{},
		"metadata":                      []any{},
		"links":                         []any{},
		"showTacticRowBackground":       false,
		"tacticRowBackground":           "#dddddd",
		"selectTechniquesAcrossTactics": true,
	}
}

func tacticShortname(c *Catalog, tacticID string) string {
	if c == nil || tacticID == "" {
		return ""
	}
	if o, ok := c.Get(tacticID); ok {
		return o.Shortname
	}
	return ""
}

type Capability struct {
	TechniqueID string   `json:"technique_id"`
	Name        string   `json:"name"`
	Domain      Domain   `json:"domain"`
	Tactics     []string `json:"tactics,omitempty"`
	Mode        string   `json:"mode"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

func (c *Catalog) Capabilities(domain Domain) []Capability {
	out := make([]Capability, 0)
	for _, o := range c.Objects {
		if o.Kind != KindTechnique || o.Revoked || (domain != "" && o.Domain != domain) {
			continue
		}
		out = append(out, Capability{
			TechniqueID: o.ExternalID,
			Name:        o.Name,
			Domain:      o.Domain,
			Tactics:     append([]string(nil), o.TacticIDs...),
			Mode:        "evidence-mapping",
			Status:      "catalogued/manual",
			Description: "ARTEX can map captured evidence and planner intent to this technique; no turnkey offensive module is enabled by default.",
			Guardrails: []string{
				"authorized-scope-only",
				"intercept-approval-required",
				"evidence-or-confirmation-required",
			},
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].TechniqueID < out[j].TechniqueID
	})
	return out
}
