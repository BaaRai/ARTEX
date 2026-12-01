package d3fend

import (
	"fmt"
	"sort"
	"strings"
)

type Profile struct {
	ID        int64    `json:"id"`
	TaskID    int64    `json:"task_id"`
	AssetID   int64    `json:"asset_id"`
	Name      string   `json:"name"`
	Objects   []string `json:"objects"`
	CreatedAt string   `json:"created_at,omitempty"`
}

type AssessmentInput struct {
	AttackID string   `json:"attack_id,omitempty"`
	Tactic   string   `json:"tactic,omitempty"`
	Artifact string   `json:"artifact,omitempty"`
	Text     string   `json:"text,omitempty"`
	Objects  []string `json:"objects,omitempty"`
	Limit    int      `json:"limit,omitempty"`
}

type Assessment struct {
	Input      AssessmentInput  `json:"input"`
	Profile    *Profile         `json:"profile,omitempty"`
	Candidates []Countermeasure `json:"candidates"`
	Selected   []Object         `json:"selected"`
	Summary    map[string]any   `json:"summary"`
}

type Capability struct {
	ObjectID    string   `json:"object_id"`
	Name        string   `json:"name"`
	Kind        Kind     `json:"kind"`
	Tactic      string   `json:"tactic,omitempty"`
	Mode        string   `json:"mode"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

type Mapping struct {
	ID         int64   `json:"id"`
	TaskID     int64   `json:"task_id"`
	EntityType string  `json:"entity_type"`
	EntityID   int64   `json:"entity_id"`
	ObjectKind Kind    `json:"object_kind"`
	ObjectID   string  `json:"object_id"`
	ObjectName string  `json:"object_name,omitempty"`
	Source     string  `json:"source"`
	Confidence float64 `json:"confidence"`
	Evidence   string  `json:"evidence,omitempty"`
	Status     string  `json:"status"`
	CreatedAt  string  `json:"created_at,omitempty"`
}

type Store interface {
	SaveMapping(*Mapping) (int64, error)
	DeleteMapping(id, taskID int64) error
	ListMappings(taskID int64, entityType string, entityID int64, objectID string) ([]Mapping, error)
	SaveProfile(*Profile) (int64, error)
	DeleteProfile(id, taskID int64) error
	ListProfiles(taskID int64, assetID int64) ([]Profile, error)
	GetProfile(id, taskID int64) (*Profile, error)
}

func NormalizeProfile(p *Profile) error {
	if p == nil {
		return fmt.Errorf("profile is nil")
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = "D3FEND countermeasure profile"
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(p.Objects))
	for _, id := range p.Objects {
		id = strings.TrimSpace(id)
		if id == "" || seen[strings.ToLower(id)] {
			continue
		}
		seen[strings.ToLower(id)] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return fmt.Errorf("at least one D3FEND object is required")
	}
	p.Objects = out
	return nil
}

func (c *Catalog) Assess(input AssessmentInput, profile *Profile) Assessment {
	report := Assessment{
		Input: input, Candidates: []Countermeasure{}, Selected: []Object{}, Summary: map[string]any{},
	}
	if c == nil {
		return report
	}
	if profile != nil {
		report.Profile = profile
		input.Objects = append(input.Objects, profile.Objects...)
	}
	byID := map[string]*Countermeasure{}
	add := func(o Object, confidence float64, evidence, attackID, tactic string) {
		entry := byID[o.ID]
		if entry == nil {
			entry = &Countermeasure{
				Object: o, Confidence: confidence, Evidence: evidence, AttackID: attackID,
				Tactic: tactic, Artifacts: []string{},
			}
			byID[o.ID] = entry
			return
		}
		if confidence > entry.Confidence {
			entry.Confidence = confidence
			entry.Evidence = evidence
		}
		if attackID != "" && entry.AttackID == "" {
			entry.AttackID = attackID
		}
		if tactic != "" && entry.Tactic == "" {
			entry.Tactic = tactic
		}
	}
	for _, id := range input.Objects {
		if o, ok := c.Get(id); ok {
			add(o, 0.7, "explicit D3FEND object selection", "", "")
			report.Selected = append(report.Selected, o)
		}
	}
	if strings.TrimSpace(input.AttackID) != "" {
		for _, candidate := range c.CountermeasuresForAttack(input.AttackID, 500) {
			add(candidate.Object, candidate.Confidence, candidate.Evidence, input.AttackID, candidate.Tactic)
		}
	}
	if strings.TrimSpace(input.Artifact) != "" {
		for _, candidate := range c.Search(SearchQuery{Text: input.Artifact, Limit: 100}) {
			if candidate.Kind == KindTechnique || candidate.Kind == KindArtifact {
				add(candidate, 0.55, "artifact evidence matched catalog object", "", "")
			}
		}
	}
	if strings.TrimSpace(input.Text) != "" {
		for _, candidate := range c.Search(SearchQuery{Text: input.Text, Limit: 100}) {
			if candidate.Kind == KindTechnique || candidate.Kind == KindTactic {
				add(candidate, 0.5, "free-text evidence matched catalog object", "", "")
			}
		}
	}
	if strings.TrimSpace(input.Tactic) != "" {
		for _, candidate := range c.ByKind(KindTechnique, 500) {
			if strings.EqualFold(candidate.Tactic, input.Tactic) {
				add(candidate, 0.45, "selected D3FEND tactic", "", input.Tactic)
			}
		}
	}
	for _, item := range byID {
		report.Candidates = append(report.Candidates, *item)
	}
	sort.Slice(report.Candidates, func(i, j int) bool {
		if report.Candidates[i].Confidence != report.Candidates[j].Confidence {
			return report.Candidates[i].Confidence > report.Candidates[j].Confidence
		}
		return report.Candidates[i].Object.ID < report.Candidates[j].Object.ID
	})
	limit := input.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if len(report.Candidates) > limit {
		report.Candidates = report.Candidates[:limit]
	}
	sort.Slice(report.Selected, func(i, j int) bool { return report.Selected[i].ID < report.Selected[j].ID })
	byTactic := map[string]int{}
	byKind := map[string]int{}
	for _, candidate := range report.Candidates {
		tactic := candidate.Tactic
		if tactic == "" {
			tactic = "unspecified"
		}
		byTactic[tactic]++
		byKind[string(candidate.Object.Kind)]++
	}
	report.Summary["candidates"] = len(report.Candidates)
	report.Summary["selected"] = len(report.Selected)
	report.Summary["by_tactic"] = byTactic
	report.Summary["by_kind"] = byKind
	return report
}

func (c *Catalog) Capabilities(kind Kind, limit int) []Capability {
	out := make([]Capability, 0)
	if c == nil {
		return out
	}
	if kind == "" {
		kind = KindTechnique
	}
	for _, o := range c.ByKind(kind, 500) {
		out = append(out, Capability{
			ObjectID: o.ID, Name: o.Name, Kind: o.Kind, Tactic: o.Tactic,
			Mode: "evidence-mapping", Status: "catalogued/manual",
			Description: "ARTEX maps captured evidence and confirmed local decisions to this D3FEND countermeasure; no offensive module is enabled by default.",
			Guardrails:  []string{"authorized-scope-only", "intercept-approval-required", "evidence-or-confirmation-required"},
		})
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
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
	m.ObjectID = strings.TrimSpace(m.ObjectID)
	if m.ObjectID == "" {
		return fmt.Errorf("object_id is required")
	}
	m.ObjectKind = Kind(strings.ToLower(strings.TrimSpace(string(m.ObjectKind))))
	if m.ObjectKind == "" {
		m.ObjectKind = KindOther
	}
	switch m.ObjectKind {
	case KindTactic, KindTechnique, KindArtifact, KindOffensive, KindControl, KindReference, KindProcedure, KindProperty, KindOther:
	default:
		return fmt.Errorf("unsupported object_kind %q", m.ObjectKind)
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
	case "observed", "planned", "mitigated", "false-positive", "accepted-risk":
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
	if o, ok := c.Get(m.ObjectID); ok {
		m.ObjectID = o.ID
		m.ObjectKind = o.Kind
		m.ObjectName = o.Name
	}
}

type CoverageRow struct {
	ObjectKind Kind     `json:"object_kind"`
	ObjectID   string   `json:"object_id"`
	ObjectName string   `json:"object_name"`
	Mappings   int      `json:"mappings"`
	Sources    []string `json:"sources,omitempty"`
}

func (c *Catalog) Coverage(mappings []Mapping, kind Kind) map[string]any {
	rows := map[string]*CoverageRow{}
	for _, m := range mappings {
		if kind != "" && m.ObjectKind != kind {
			continue
		}
		row := rows[m.ObjectID]
		if row == nil {
			row = &CoverageRow{
				ObjectKind: m.ObjectKind, ObjectID: m.ObjectID,
				ObjectName: m.ObjectName, Sources: []string{},
			}
			rows[m.ObjectID] = row
		}
		row.Mappings++
		if m.Source != "" {
			row.Sources = append(row.Sources, m.Source)
		}
	}
	out := make([]CoverageRow, 0, len(rows))
	for _, row := range rows {
		row.Sources = uniqueSorted(row.Sources)
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObjectID < out[j].ObjectID })
	return map[string]any{"rows": out, "total": len(out)}
}
