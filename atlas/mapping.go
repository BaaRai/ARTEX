package atlas

import (
	"fmt"
	"sort"
	"strings"
)

type Mapping struct {
	ID            int64    `json:"id"`
	TaskID        int64    `json:"task_id"`
	EntityType    string   `json:"entity_type"`
	EntityID      int64    `json:"entity_id"`
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name,omitempty"`
	TacticIDs     []string `json:"tactic_ids,omitempty"`
	Source        string   `json:"source"`
	Confidence    float64  `json:"confidence"`
	Evidence      string   `json:"evidence,omitempty"`
	Status        string   `json:"status"`
	CreatedAt     string   `json:"created_at,omitempty"`
}

type Store interface {
	SaveMapping(*Mapping) (int64, error)
	DeleteMapping(id, taskID int64) error
	ListMappings(taskID int64, entityType string, entityID int64, techniqueID string) ([]Mapping, error)
	SaveProfile(*Profile) (int64, error)
	DeleteProfile(id, taskID int64) error
	ListProfiles(taskID, assetID int64) ([]Profile, error)
}

type Profile struct {
	ID        int64    `json:"id"`
	TaskID    int64    `json:"task_id"`
	AssetID   int64    `json:"asset_id"`
	Name      string   `json:"name"`
	Objects   []string `json:"objects"`
	CreatedAt string   `json:"created_at,omitempty"`
}

func NormalizeProfile(p *Profile) error {
	if p == nil {
		return fmt.Errorf("profile is nil")
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return fmt.Errorf("name is required")
	}
	p.Objects = uniqueSorted(p.Objects)
	return nil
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
	if o, ok := c.Get(m.TechniqueID); ok && o.Kind == KindTechnique {
		m.TechniqueID = o.ExternalID
		m.TechniqueName = o.Name
		m.TacticIDs = o.TacticIDs
	}
}

type CoverageRow struct {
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
	type key struct{ tactic, technique string }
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
			k := key{tacticID, o.ExternalID}
			row := rows[k]
			if row == nil {
				tacticName := tacticID
				if t, ok := c.Get(tacticID); ok {
					tacticName = t.Name
				}
				row = &CoverageRow{
					TacticID: tacticID, TacticName: tacticName,
					TechniqueID: o.ExternalID, TechniqueName: o.Name, Subtechnique: o.Subtechnique,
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
		if out[i].TacticID != out[j].TacticID {
			return out[i].TacticID < out[j].TacticID
		}
		return out[i].TechniqueID < out[j].TechniqueID
	})
	byTactic := map[string]int{}
	for _, row := range out {
		byTactic[row.TacticID]++
	}
	return CoverageReport{
		Rows: out,
		Summary: map[string]any{
			"mapped_technique_tactic_pairs": len(out),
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

func NavigatorLayer(c *Catalog, name string, mappings []Mapping) map[string]any {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "ARTEX ATLAS coverage"
	}
	report := c.Coverage(mappings)
	techniques := make([]map[string]any, 0)
	for _, row := range report.Rows {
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
	return map[string]any{
		"name":         name,
		"versions":     map[string]any{"atlas": c.Version, "navigator": "1.0", "layer": "4.5"},
		"domain":       "ATLAS",
		"description":  "Generated by ARTEX from local MITRE ATLAS mappings; scores reflect mapping count.",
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
	Tactics     []string `json:"tactics,omitempty"`
	Mode        string   `json:"mode"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

func (c *Catalog) Capabilities() []Capability {
	out := make([]Capability, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if o.Kind != KindTechnique {
			continue
		}
		out = append(out, Capability{
			TechniqueID: o.ExternalID, Name: o.Name, Tactics: o.Tactics,
			Mode: "catalogued", Status: "manual",
			Description: o.Description,
			Guardrails: []string{
				"evidence-mapping only",
				"no automated adversarial execution",
				"writes require confirm=true",
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TechniqueID < out[j].TechniqueID })
	return out
}
