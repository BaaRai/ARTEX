package capec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type Mapping struct {
	ID          int64    `json:"id"`
	TaskID      int64    `json:"task_id"`
	EntityType  string   `json:"entity_type"`
	EntityID    int64    `json:"entity_id"`
	PatternID   string   `json:"pattern_id"`
	PatternName string   `json:"pattern_name,omitempty"`
	Weaknesses  []string `json:"weaknesses,omitempty"`
	Taxonomy    []string `json:"taxonomy,omitempty"`
	Source      string   `json:"source"`
	Confidence  float64  `json:"confidence"`
	Evidence    string   `json:"evidence,omitempty"`
	Status      string   `json:"status"`
	CreatedAt   string   `json:"created_at,omitempty"`
}

type Store interface {
	SaveMapping(*Mapping) (int64, error)
	DeleteMapping(id, taskID int64) error
	ListMappings(taskID int64, entityType string, entityID int64, patternID string) ([]Mapping, error)
}

func NormalizePatternID(value string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(value))
	if id == "" {
		return "", fmt.Errorf("pattern_id is required")
	}
	if strings.HasPrefix(id, "CAPEC-") && !strings.HasPrefix(id, "CAPEC-CATEGORY-") && !strings.HasPrefix(id, "CAPEC-VIEW-") {
		return id, nil
	}
	if _, err := strconv.Atoi(id); err == nil {
		return "CAPEC-" + id, nil
	}
	return "", fmt.Errorf("unsupported pattern_id %q", value)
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
	id, err := NormalizePatternID(m.PatternID)
	if err != nil {
		return err
	}
	m.PatternID = id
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

func (c *Catalog) EnrichMapping(m *Mapping) bool {
	if m == nil || c == nil {
		return false
	}
	o, ok := c.Get(m.PatternID)
	if !ok || o.Kind != KindPattern {
		return false
	}
	m.PatternID = o.ExternalID
	m.PatternName = o.Name
	m.Weaknesses = append([]string(nil), o.Weaknesses...)
	m.Taxonomy = make([]string, 0, len(o.Taxonomy))
	for _, item := range o.Taxonomy {
		if item.EntryID != "" {
			m.Taxonomy = append(m.Taxonomy, item.EntryID)
		}
	}
	return true
}

type CoverageRow struct {
	PatternID   string   `json:"pattern_id"`
	PatternName string   `json:"pattern_name"`
	Abstraction string   `json:"abstraction,omitempty"`
	Status      string   `json:"status,omitempty"`
	Mappings    int      `json:"mappings"`
	Sources     []string `json:"sources,omitempty"`
	Entities    []string `json:"entities,omitempty"`
	Weaknesses  []string `json:"weaknesses,omitempty"`
}

type CoverageReport struct {
	Rows    []CoverageRow  `json:"rows"`
	Summary map[string]any `json:"summary"`
}

func (c *Catalog) Coverage(mappings []Mapping) CoverageReport {
	rows := map[string]*CoverageRow{}
	for _, m := range mappings {
		o, ok := c.Get(m.PatternID)
		if !ok || o.Kind != KindPattern {
			continue
		}
		row := rows[o.ExternalID]
		if row == nil {
			row = &CoverageRow{
				PatternID: o.ExternalID, PatternName: o.Name,
				Abstraction: o.Abstraction, Status: o.Status,
				Weaknesses: append([]string(nil), o.Weaknesses...),
			}
			rows[o.ExternalID] = row
		}
		row.Mappings++
		row.Sources = appendUnique(row.Sources, m.Source)
		row.Entities = appendUnique(row.Entities, fmt.Sprintf("%s:%d", m.EntityType, m.EntityID))
	}
	out := make([]CoverageRow, 0, len(rows))
	for _, row := range rows {
		sort.Strings(row.Sources)
		sort.Strings(row.Entities)
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return patternNumber(out[i].PatternID) < patternNumber(out[j].PatternID) })
	byAbstraction := map[string]int{}
	byStatus := map[string]int{}
	for _, row := range out {
		byAbstraction[row.Abstraction]++
		byStatus[row.Status]++
	}
	return CoverageReport{
		Rows: out,
		Summary: map[string]any{
			"mapped_patterns": len(out),
			"by_abstraction":  byAbstraction,
			"by_status":       byStatus,
		},
	}
}

func patternNumber(id string) int {
	value, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(id), "CAPEC-"))
	if err != nil {
		return 0
	}
	return value
}

func appendUnique(values []string, value string) []string {
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

type Capability struct {
	PatternID   string   `json:"pattern_id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Abstraction string   `json:"abstraction,omitempty"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

func (c *Catalog) Capabilities() []Capability {
	out := make([]Capability, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if o.Kind != KindPattern {
			continue
		}
		out = append(out, Capability{
			PatternID: o.ExternalID, Name: o.Name, Status: o.Status,
			Abstraction: o.Abstraction, Description: o.Description,
			Guardrails: []string{
				"evidence-mapping only",
				"no automated adversarial execution",
				"writes require confirm=true",
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return patternNumber(out[i].PatternID) < patternNumber(out[j].PatternID) })
	return out
}
