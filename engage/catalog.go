package engage

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/json/*.json
var dataFS embed.FS

const (
	Version       = "1.0"
	SourceURL     = "https://www.mitre.org/news-insights/impact-story/mitre-engage-framework-and-community-cyber-deception"
	HomepageURL   = "https://engage.mitre.org/"
	RepositoryURL = "https://github.com/mitre/engage"
	LastUpdated   = "2024-03-28"
)

type Kind string

const (
	KindGoal            Kind = "goal"
	KindApproach        Kind = "approach"
	KindActivity        Kind = "activity"
	KindVulnerability   Kind = "vulnerability"
	KindAttackTechnique Kind = "attack-technique"
	KindAttackTactic    Kind = "attack-tactic"
	KindReference       Kind = "reference"
	KindOther           Kind = "other"
)

type Detail struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type Vulnerability struct {
	ID          string `json:"id"`
	Description string `json:"description,omitempty"`
	EAV         string `json:"eav,omitempty"`
}

type AttackTechnique struct {
	ID            string   `json:"id"`
	Name          string   `json:"name,omitempty"`
	AttackTactics []string `json:"attack_tactics,omitempty"`
}

type Reference struct {
	ID         string   `json:"id"`
	Title      string   `json:"title,omitempty"`
	URL        string   `json:"url,omitempty"`
	ActivityID string   `json:"activity_id,omitempty"`
	Activities []string `json:"activities,omitempty"`
}

type Object struct {
	ID               string            `json:"id"`
	ExternalID       string            `json:"external_id,omitempty"`
	Kind             Kind              `json:"kind"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	LongDescription  string            `json:"long_description,omitempty"`
	Type             string            `json:"type,omitempty"`
	Goals            []string          `json:"goals,omitempty"`
	Approaches       []string          `json:"approaches,omitempty"`
	Activities       []string          `json:"activities,omitempty"`
	Vulnerabilities  []Vulnerability   `json:"vulnerabilities,omitempty"`
	AttackTechniques []AttackTechnique `json:"attack_techniques,omitempty"`
	AttackTactics    []Detail          `json:"attack_tactics,omitempty"`
	References       []Reference       `json:"references,omitempty"`
	URL              string            `json:"url,omitempty"`
}

type Relationship struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Description string `json:"description,omitempty"`
}

type AttackMapping struct {
	AttackID        string `json:"attack_id"`
	AttackTechnique string `json:"attack_technique"`
	EAVID           string `json:"eav_id"`
	EAV             string `json:"eav"`
	ActivityID      string `json:"eac_id"`
	ActivityName    string `json:"eac"`
}

type SearchQuery struct {
	Text     string
	Kind     Kind
	Goal     string
	Approach string
	AttackID string
	EAVID    string
	Limit    int
}

type Catalog struct {
	Version        string          `json:"version"`
	SourceURL      string          `json:"source_url"`
	HomepageURL    string          `json:"homepage_url"`
	RepositoryURL  string          `json:"repository_url"`
	LastUpdated    string          `json:"last_updated"`
	Objects        []Object        `json:"objects"`
	Relationships  []Relationship  `json:"relationships"`
	AttackMappings []AttackMapping `json:"attack_mappings"`
	Stats          map[string]any  `json:"stats"`

	byID map[string]int
}

type rawNamed struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	LongDescription string `json:"long_description"`
}

type rawGoalDetail struct {
	Type            string   `json:"type"`
	Approaches      []string `json:"approaches"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	LongDescription string   `json:"long_description"`
}

type rawApproachDetail struct {
	Type            string   `json:"type"`
	Goals           []string `json:"goals"`
	Activities      []string `json:"activities"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	LongDescription string   `json:"long_description"`
}

type rawActivityDetail struct {
	Type             string            `json:"type"`
	Goals            []string          `json:"goals"`
	Approaches       []string          `json:"approaches"`
	Vulnerabilities  []Vulnerability   `json:"vulnerabilities"`
	AttackTechniques []AttackTechnique `json:"attack_techniques"`
	AttackTactics    []Detail          `json:"attack_tactics"`
	References       []Reference       `json:"references"`
	Name             string            `json:"name"`
	Description      string            `json:"description"`
	LongDescription  string            `json:"long_description"`
}

type rawPair struct {
	GoalID     string `json:"goal_id"`
	ApproachID string `json:"approach_id"`
	ActivityID string `json:"activity_id"`
}

type rawAttackTacticEntry struct {
	AttackTechnique struct {
		ID            string   `json:"id"`
		Name          string   `json:"name"`
		AttackTactics []string `json:"attack_tactics"`
	} `json:"attack_technique"`
	AttackTactics []Detail `json:"attack_tactics"`
}

var (
	loadOnce      sync.Once
	cached        *Catalog
	cachedLoadErr error
)

func Load() (*Catalog, error) {
	loadOnce.Do(func() { cached, cachedLoadErr = loadCatalog() })
	return cached, cachedLoadErr
}

func readJSON(name string, dst any) error {
	b, err := dataFS.ReadFile("data/json/" + name)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

func loadCatalog() (*Catalog, error) {
	var goals, approaches, activities []rawNamed
	var goalDetails map[string]rawGoalDetail
	var approachDetails map[string]rawApproachDetail
	var activityDetails map[string]rawActivityDetail
	var goalApproachMappings, approachActivityMappings []rawPair
	var references []Reference
	var attackMappings []AttackMapping
	var attackTacticsTechniques map[string]rawAttackTacticEntry
	var approachMatrix []json.RawMessage

	for _, item := range []struct {
		name string
		dst  any
	}{
		{"goals.json", &goals},
		{"approaches.json", &approaches},
		{"activities.json", &activities},
		{"goal_details.json", &goalDetails},
		{"approach_details.json", &approachDetails},
		{"activity_details.json", &activityDetails},
		{"goal_approach_mappings.json", &goalApproachMappings},
		{"approach_activity_mappings.json", &approachActivityMappings},
		{"references.json", &references},
		{"attack_mapping.json", &attackMappings},
		{"attack_tactics_techniques.json", &attackTacticsTechniques},
		{"approach_matrix.json", &approachMatrix},
	} {
		if err := readJSON(item.name, item.dst); err != nil {
			return nil, err
		}
	}

	c := &Catalog{
		Version:        Version,
		SourceURL:      SourceURL,
		HomepageURL:    HomepageURL,
		RepositoryURL:  RepositoryURL,
		LastUpdated:    LastUpdated,
		AttackMappings: attackMappings,
	}

	relSeen := map[string]bool{}
	addRel := func(kind, source, target, description string) {
		key := kind + "|" + source + "|" + target
		if relSeen[key] {
			return
		}
		relSeen[key] = true
		c.Relationships = append(c.Relationships, Relationship{
			ID:   fmt.Sprintf("rel-%d", len(c.Relationships)+1),
			Kind: kind, Source: source, Target: target, Description: description,
		})
	}

	for _, raw := range goals {
		o := Object{ID: raw.ID, ExternalID: raw.ID, Kind: KindGoal, Name: raw.Name, Description: raw.Description, LongDescription: raw.LongDescription}
		if d, ok := goalDetails[raw.ID]; ok {
			o.Type = d.Type
			o.Approaches = uniqueSorted(d.Approaches)
		}
		c.Objects = append(c.Objects, o)
	}
	for _, pair := range goalApproachMappings {
		addRel("goal-approach", pair.GoalID, pair.ApproachID, "")
		if o, ok := findObject(c, pair.GoalID); ok {
			o.Approaches = appendUnique(o.Approaches, pair.ApproachID)
			sort.Strings(o.Approaches)
		}
	}

	for _, raw := range approaches {
		o := Object{ID: raw.ID, ExternalID: raw.ID, Kind: KindApproach, Name: raw.Name, Description: raw.Description, LongDescription: raw.LongDescription}
		if d, ok := approachDetails[raw.ID]; ok {
			o.Type = d.Type
			o.Goals = uniqueSorted(d.Goals)
			o.Activities = uniqueSorted(d.Activities)
		}
		c.Objects = append(c.Objects, o)
	}
	for _, pair := range approachActivityMappings {
		addRel("approach-activity", pair.ApproachID, pair.ActivityID, "")
		if o, ok := findObject(c, pair.ApproachID); ok {
			o.Activities = appendUnique(o.Activities, pair.ActivityID)
			sort.Strings(o.Activities)
		}
	}

	for _, raw := range activities {
		o := Object{ID: raw.ID, ExternalID: raw.ID, Kind: KindActivity, Name: raw.Name, Description: raw.Description, LongDescription: raw.LongDescription}
		if d, ok := activityDetails[raw.ID]; ok {
			o.Type = d.Type
			o.Goals = uniqueSorted(d.Goals)
			o.Approaches = uniqueSorted(d.Approaches)
			o.Vulnerabilities = d.Vulnerabilities
			o.AttackTechniques = d.AttackTechniques
			o.AttackTactics = d.AttackTactics
			o.References = d.References
			sort.Slice(o.Vulnerabilities, func(i, j int) bool { return o.Vulnerabilities[i].ID < o.Vulnerabilities[j].ID })
			sort.Slice(o.AttackTechniques, func(i, j int) bool { return o.AttackTechniques[i].ID < o.AttackTechniques[j].ID })
			sort.Slice(o.AttackTactics, func(i, j int) bool { return o.AttackTactics[i].ID < o.AttackTactics[j].ID })
		}
		for _, ref := range o.References {
			addRel("activity-reference", raw.ID, ref.ID, ref.Title)
		}
		c.Objects = append(c.Objects, o)
	}

	for _, o := range c.Objects {
		if o.Kind != KindActivity {
			continue
		}
		for _, goalID := range o.Goals {
			addRel("activity-goal", o.ID, goalID, "")
		}
		for _, approachID := range o.Approaches {
			addRel("activity-approach", o.ID, approachID, "")
		}
		for _, v := range o.Vulnerabilities {
			addRel("activity-vulnerability", o.ID, v.ID, v.Description)
		}
		for _, at := range o.AttackTechniques {
			addRel("activity-attack-technique", o.ID, at.ID, at.Name)
		}
	}

	vulns := map[string]Vulnerability{}
	for _, o := range c.Objects {
		if o.Kind != KindActivity {
			continue
		}
		for _, v := range o.Vulnerabilities {
			if v.ID == "" {
				continue
			}
			v.EAV = strings.TrimSpace(v.Description)
			v.Description = strings.TrimSpace(v.Description)
			if existing, ok := vulns[v.ID]; !ok || existing.Description == "" {
				vulns[v.ID] = v
			}
		}
	}
	for _, m := range attackMappings {
		if m.EAVID == "" {
			continue
		}
		if _, ok := vulns[m.EAVID]; !ok {
			vulns[m.EAVID] = Vulnerability{ID: m.EAVID, Description: strings.TrimSpace(m.EAV), EAV: strings.TrimSpace(m.EAV)}
		}
	}
	vulnIDs := sortedKeys(vulns)
	for _, id := range vulnIDs {
		c.Objects = append(c.Objects, Object{ID: id, ExternalID: id, Kind: KindVulnerability, Name: id, Description: vulns[id].Description, LongDescription: vulns[id].Description})
	}

	refs := map[string]Reference{}
	for _, ref := range references {
		if ref.ID == "" {
			continue
		}
		if existing, ok := refs[ref.ID]; ok {
			existing.Activities = appendUnique(existing.Activities, ref.ActivityID)
			refs[ref.ID] = existing
			continue
		}
		ref.Activities = appendUnique(nil, ref.ActivityID)
		refs[ref.ID] = ref
	}
	for _, o := range c.Objects {
		if o.Kind != KindActivity {
			continue
		}
		for _, ref := range o.References {
			if ref.ID == "" {
				continue
			}
			existing := refs[ref.ID]
			existing.ID = ref.ID
			existing.Title = ref.Title
			existing.URL = ref.URL
			existing.Activities = appendUnique(existing.Activities, o.ID)
			sort.Strings(existing.Activities)
			refs[ref.ID] = existing
		}
	}
	refIDs := sortedKeys(refs)
	for _, id := range refIDs {
		ref := refs[id]
		c.Objects = append(c.Objects, Object{ID: id, ExternalID: id, Kind: KindReference, Name: ref.Title, Description: ref.URL, Activities: ref.Activities, URL: ref.URL})
	}

	attacks := map[string]Object{}
	for id, entry := range attackTacticsTechniques {
		attack := Object{ID: id, ExternalID: id, Kind: KindAttackTechnique, Name: entry.AttackTechnique.Name, AttackTactics: entry.AttackTactics}
		attack.AttackTechniques = []AttackTechnique{{ID: id, Name: entry.AttackTechnique.Name, AttackTactics: entry.AttackTechnique.AttackTactics}}
		attacks[id] = attack
	}
	for _, m := range attackMappings {
		if m.AttackID == "" {
			continue
		}
		if _, ok := attacks[m.AttackID]; !ok {
			attacks[m.AttackID] = Object{ID: m.AttackID, ExternalID: m.AttackID, Kind: KindAttackTechnique, Name: m.AttackTechnique}
		}
		addRel("attack-mapping", m.AttackID, m.ActivityID, m.EAVID)
		if o, ok := findObject(c, m.ActivityID); ok {
			o.AttackTechniques = appendUniqueAttack(o.AttackTechniques, AttackTechnique{ID: m.AttackID, Name: m.AttackTechnique})
			sort.Slice(o.AttackTechniques, func(i, j int) bool { return o.AttackTechniques[i].ID < o.AttackTechniques[j].ID })
		}
	}
	attackIDs := sortedKeys(attacks)
	attackTactics := map[string]Detail{}
	for _, id := range attackIDs {
		o := attacks[id]
		for _, tactic := range o.AttackTactics {
			if tactic.ID == "" {
				continue
			}
			attackTactics[tactic.ID] = tactic
			addRel("attack-technique-tactic", o.ID, tactic.ID, tactic.Name)
		}
		c.Objects = append(c.Objects, o)
	}
	tacticIDs := sortedKeys(attackTactics)
	for _, id := range tacticIDs {
		c.Objects = append(c.Objects, Object{ID: id, ExternalID: id, Kind: KindAttackTactic, Name: attackTactics[id].Name})
	}

	sort.Slice(c.Objects, func(i, j int) bool {
		if c.Objects[i].Kind != c.Objects[j].Kind {
			return c.Objects[i].Kind < c.Objects[j].Kind
		}
		return c.Objects[i].ID < c.Objects[j].ID
	})
	sort.Slice(c.Relationships, func(i, j int) bool {
		if c.Relationships[i].Kind != c.Relationships[j].Kind {
			return c.Relationships[i].Kind < c.Relationships[j].Kind
		}
		if c.Relationships[i].Source != c.Relationships[j].Source {
			return c.Relationships[i].Source < c.Relationships[j].Source
		}
		return c.Relationships[i].Target < c.Relationships[j].Target
	})
	for i := range c.Relationships {
		c.Relationships[i].ID = fmt.Sprintf("rel-%04d", i+1)
	}

	c.byID = make(map[string]int, len(c.Objects))
	for i, o := range c.Objects {
		c.byID[o.ID] = i
		if o.ExternalID != "" && o.ExternalID != o.ID {
			c.byID[o.ExternalID] = i
		}
	}

	c.Stats = map[string]any{
		"objects":                    len(c.Objects),
		"relationships":              len(c.Relationships),
		"goals":                      countKind(c, KindGoal),
		"strategic_goals":            countPrefix(c, KindGoal, "SGO"),
		"engagement_goals":           countPrefix(c, KindGoal, "EGO"),
		"approaches":                 countKind(c, KindApproach),
		"strategic_approaches":       countPrefix(c, KindApproach, "SAP"),
		"engagement_approaches":      countPrefix(c, KindApproach, "EAP"),
		"activities":                 countKind(c, KindActivity),
		"strategic_activities":       countPrefix(c, KindActivity, "SAC"),
		"engagement_activities":      countPrefix(c, KindActivity, "EAC"),
		"vulnerabilities":            len(vulns),
		"attack_techniques":          len(attacks),
		"attack_tactics":             len(attackTactics),
		"attack_mappings":            len(attackMappings),
		"references":                 len(refs),
		"reference_rows":             len(references),
		"goal_approach_mappings":     len(goalApproachMappings),
		"approach_activity_mappings": len(approachActivityMappings),
		"matrix_rows":                len(approachMatrix),
	}
	return c, nil
}

func findObject(c *Catalog, id string) (*Object, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	for i := range c.Objects {
		if c.Objects[i].ID == id || c.Objects[i].ExternalID == id {
			return &c.Objects[i], true
		}
	}
	return nil, false
}

func countKind(c *Catalog, kind Kind) int {
	n := 0
	for _, o := range c.Objects {
		if o.Kind == kind {
			n++
		}
	}
	return n
}

func countPrefix(c *Catalog, kind Kind, prefix string) int {
	n := 0
	for _, o := range c.Objects {
		if o.Kind == kind && strings.HasPrefix(o.ID, prefix) {
			n++
		}
	}
	return n
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueSorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	uniq := make([]string, 0, len(out))
	for i, v := range out {
		if i == 0 || v != out[i-1] {
			uniq = append(uniq, v)
		}
	}
	return uniq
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

func appendUniqueAttack(in []AttackTechnique, value AttackTechnique) []AttackTechnique {
	for _, v := range in {
		if v.ID == value.ID {
			return in
		}
	}
	return append(in, value)
}

func (c *Catalog) Get(id string) (*Object, bool) {
	if c == nil {
		return nil, false
	}
	if i, ok := c.byID[strings.ToUpper(strings.TrimSpace(id))]; ok {
		return &c.Objects[i], true
	}
	return nil, false
}

func (c *Catalog) ByKind(kind Kind) []Object {
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if o.Kind == kind {
			out = append(out, o)
		}
	}
	return out
}

func (c *Catalog) Related(id string) ([]Object, []Relationship) {
	objects := make([]Object, 0)
	relationships := make([]Relationship, 0)
	if c == nil {
		return objects, relationships
	}
	for _, rel := range c.Relationships {
		if rel.Source != id && rel.Target != id {
			continue
		}
		relationships = append(relationships, rel)
		other := rel.Target
		if other == id {
			other = rel.Source
		}
		if o, ok := c.Get(other); ok {
			objects = append(objects, *o)
		}
	}
	return objects, relationships
}

func (c *Catalog) Search(q SearchQuery) []Object {
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	for _, o := range c.Objects {
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if q.Goal != "" && !containsFold(o.Goals, q.Goal) && !equalFold(o.ID, q.Goal) {
			continue
		}
		if q.Approach != "" && !containsFold(o.Approaches, q.Approach) && !equalFold(o.ID, q.Approach) {
			continue
		}
		if q.AttackID != "" && !equalFold(o.ID, q.AttackID) && !hasAttackID(o, q.AttackID) {
			continue
		}
		if q.EAVID != "" && !equalFold(o.ID, q.EAVID) && !hasVulnerability(o, q.EAVID) {
			continue
		}
		if text != "" && !objectMatchesText(o, text) {
			continue
		}
		out = append(out, o)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func objectMatchesText(o Object, text string) bool {
	fields := []string{o.ID, o.Name, o.Description, o.LongDescription, o.URL}
	for _, v := range o.Goals {
		fields = append(fields, v)
	}
	for _, v := range o.Approaches {
		fields = append(fields, v)
	}
	for _, v := range o.Activities {
		fields = append(fields, v)
	}
	for _, v := range o.AttackTechniques {
		fields = append(fields, v.ID, v.Name)
	}
	for _, v := range o.Vulnerabilities {
		fields = append(fields, v.ID, v.Description)
	}
	for _, v := range o.References {
		fields = append(fields, v.ID, v.Title, v.URL)
	}
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), text) {
			return true
		}
	}
	return false
}

func containsFold(values []string, want string) bool {
	for _, v := range values {
		if equalFold(v, want) {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func hasAttackID(o Object, id string) bool {
	for _, at := range o.AttackTechniques {
		if equalFold(at.ID, id) {
			return true
		}
	}
	return false
}

func hasVulnerability(o Object, id string) bool {
	for _, v := range o.Vulnerabilities {
		if equalFold(v.ID, id) {
			return true
		}
	}
	return false
}

func (c *Catalog) AttackMappingsFor(id string) []AttackMapping {
	out := make([]AttackMapping, 0)
	if c == nil {
		return out
	}
	id = strings.ToUpper(strings.TrimSpace(id))
	for _, m := range c.AttackMappings {
		if m.AttackID == id || m.EAVID == id || m.ActivityID == id {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AttackID != out[j].AttackID {
			return out[i].AttackID < out[j].AttackID
		}
		if out[i].EAVID != out[j].EAVID {
			return out[i].EAVID < out[j].EAVID
		}
		return out[i].ActivityID < out[j].ActivityID
	})
	return out
}

func (c *Catalog) Matrix() map[string]any {
	goals := make([]map[string]any, 0)
	if c == nil {
		return map[string]any{"goals": goals}
	}
	for _, goal := range c.ByKind(KindGoal) {
		approaches := make([]map[string]any, 0)
		for _, approachID := range goal.Approaches {
			approach, ok := c.Get(approachID)
			if !ok {
				continue
			}
			activities := make([]Object, 0, len(approach.Activities))
			for _, activityID := range approach.Activities {
				if o, ok := c.Get(activityID); ok {
					activities = append(activities, *o)
				}
			}
			approaches = append(approaches, map[string]any{"approach": approach, "activities": activities})
		}
		goals = append(goals, map[string]any{"goal": goal, "approaches": approaches})
	}
	return map[string]any{"goals": goals}
}
