package engage

import (
	"fmt"
	"sort"
	"strings"
)

type Mapping struct {
	ID           int64    `json:"id"`
	TaskID       int64    `json:"task_id"`
	EntityType   string   `json:"entity_type"`
	EntityID     int64    `json:"entity_id"`
	ActivityID   string   `json:"activity_id"`
	ActivityName string   `json:"activity_name,omitempty"`
	GoalIDs      []string `json:"goal_ids,omitempty"`
	ApproachIDs  []string `json:"approach_ids,omitempty"`
	Status       string   `json:"status"`
	Source       string   `json:"source"`
	Confidence   float64  `json:"confidence"`
	Evidence     string   `json:"evidence,omitempty"`
	CreatedAt    string   `json:"created_at,omitempty"`
}

type Store interface {
	SaveMapping(*Mapping) (int64, error)
	DeleteMapping(id, taskID int64) error
	ListMappings(taskID int64, entityType string, entityID int64, activityID string) ([]Mapping, error)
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
	m.ActivityID = strings.ToUpper(strings.TrimSpace(m.ActivityID))
	if m.ActivityID == "" {
		return fmt.Errorf("activity_id is required")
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
	if o, ok := c.Get(m.ActivityID); ok && o.Kind == KindActivity {
		m.ActivityID = o.ExternalID
		m.ActivityName = o.Name
		m.GoalIDs = append([]string(nil), o.Goals...)
		m.ApproachIDs = append([]string(nil), o.Approaches...)
	}
}

type CoverageRow struct {
	ActivityID   string   `json:"activity_id"`
	ActivityName string   `json:"activity_name"`
	Type         string   `json:"type,omitempty"`
	Goals        []string `json:"goals,omitempty"`
	Approaches   []string `json:"approaches,omitempty"`
	Mappings     int      `json:"mappings"`
	Sources      []string `json:"sources,omitempty"`
	Entities     []string `json:"entities,omitempty"`
}

type CoverageReport struct {
	Rows    []CoverageRow  `json:"rows"`
	Summary map[string]any `json:"summary"`
}

func (c *Catalog) Coverage(mappings []Mapping) CoverageReport {
	rows := map[string]*CoverageRow{}
	for _, m := range mappings {
		o, ok := c.Get(m.ActivityID)
		if !ok || o.Kind != KindActivity {
			continue
		}
		row := rows[o.ExternalID]
		if row == nil {
			row = &CoverageRow{
				ActivityID: o.ExternalID, ActivityName: o.Name, Type: o.Type,
				Goals: append([]string(nil), o.Goals...), Approaches: append([]string(nil), o.Approaches...),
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
	sort.Slice(out, func(i, j int) bool { return out[i].ActivityID < out[j].ActivityID })
	byGoal := map[string]int{}
	for _, row := range out {
		for _, goalID := range row.Goals {
			byGoal[goalID]++
		}
	}
	return CoverageReport{
		Rows: out,
		Summary: map[string]any{
			"mapped_activities": len(out),
			"by_goal":           byGoal,
		},
	}
}

func Layer(c *Catalog, name string, mappings []Mapping) map[string]any {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "ARTEX Engage coverage"
	}
	report := c.Coverage(mappings)
	counts := map[string]int{}
	for _, row := range report.Rows {
		counts[row.ActivityID] = row.Mappings
	}
	goals := make([]map[string]any, 0)
	if c != nil {
		for _, goal := range c.ByKind(KindGoal) {
			approaches := make([]map[string]any, 0)
			for _, approachID := range goal.Approaches {
				approach, ok := c.Get(approachID)
				if !ok {
					continue
				}
				activities := make([]map[string]any, 0, len(approach.Activities))
				for _, activityID := range approach.Activities {
					activity, ok := c.Get(activityID)
					if !ok {
						continue
					}
					score := counts[activity.ExternalID] * 25
					if score > 100 {
						score = 100
					}
					activities = append(activities, map[string]any{
						"id": activity.ExternalID, "name": activity.Name,
						"mappings": counts[activity.ExternalID], "score": score,
					})
				}
				approaches = append(approaches, map[string]any{
					"id": approach.ExternalID, "name": approach.Name, "activities": activities,
				})
			}
			goals = append(goals, map[string]any{
				"id": goal.ExternalID, "name": goal.Name, "approaches": approaches,
			})
		}
	}
	return map[string]any{
		"name":        name,
		"domain":      "Engage",
		"version":     Version,
		"description": "Generated by ARTEX from local MITRE Engage mappings; scores reflect mapping count.",
		"goals":       goals,
		"summary":     report.Summary,
	}
}

type Capability struct {
	ActivityID  string   `json:"activity_id"`
	Name        string   `json:"name"`
	Goals       []string `json:"goals,omitempty"`
	Approaches  []string `json:"approaches,omitempty"`
	Status      string   `json:"status"`
	Mode        string   `json:"mode"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

func (c *Catalog) Capabilities() []Capability {
	out := make([]Capability, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if o.Kind != KindActivity {
			continue
		}
		out = append(out, Capability{
			ActivityID: o.ExternalID, Name: o.Name, Goals: o.Goals, Approaches: o.Approaches,
			Status: "manual", Mode: "planning", Description: o.Description,
			Guardrails: []string{
				"defensive planning only",
				"no adversary contact automation",
				"writes require confirm=true",
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ActivityID < out[j].ActivityID })
	return out
}
