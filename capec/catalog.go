package capec

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/capec.json
var catalogFS embed.FS

const (
	Version      = "3.9"
	SourceURL    = "https://capec.mitre.org/"
	CatalogURL   = "https://capec.mitre.org/data/xml/capec_latest.xml"
	SourceSHA256 = "70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d"
	KindPattern  = "pattern"
	KindCategory = "category"
	KindView     = "view"
)

type Kind = string

type Related struct {
	Nature  string `json:"nature"`
	CAPECID string `json:"capec_id"`
}

type AttackStep struct {
	Step        string   `json:"step"`
	Phase       string   `json:"phase"`
	Description string   `json:"description"`
	Techniques  []string `json:"techniques,omitempty"`
}

type Skill struct {
	Level       string `json:"level"`
	Description string `json:"description"`
}

type Consequence struct {
	Scopes []string `json:"scopes,omitempty"`
	Impact string   `json:"impact,omitempty"`
	Note   string   `json:"note,omitempty"`
}

type Taxonomy struct {
	Taxonomy  string `json:"taxonomy"`
	EntryID   string `json:"entry_id,omitempty"`
	EntryName string `json:"entry_name,omitempty"`
}

type ExternalReference struct {
	Authors   []string `json:"authors,omitempty"`
	Title     string   `json:"title,omitempty"`
	Year      string   `json:"year,omitempty"`
	Month     string   `json:"month,omitempty"`
	Publisher string   `json:"publisher,omitempty"`
}

type Object struct {
	ID             string        `json:"id"`
	SourceID       string        `json:"source_id"`
	ExternalID     string        `json:"external_id"`
	Kind           Kind          `json:"kind"`
	Name           string        `json:"name"`
	Description    string        `json:"description,omitempty"`
	URL            string        `json:"url,omitempty"`
	Status         string        `json:"status,omitempty"`
	Abstraction    string        `json:"abstraction,omitempty"`
	Severity       string        `json:"severity,omitempty"`
	Likelihood     string        `json:"likelihood,omitempty"`
	Type           string        `json:"type,omitempty"`
	Created        string        `json:"created,omitempty"`
	Modified       string        `json:"modified,omitempty"`
	Related        []Related     `json:"related,omitempty"`
	ExecutionFlow  []AttackStep  `json:"execution_flow,omitempty"`
	Prerequisites  []string      `json:"prerequisites,omitempty"`
	Skills         []Skill       `json:"skills,omitempty"`
	Resources      []string      `json:"resources,omitempty"`
	Consequences   []Consequence `json:"consequences,omitempty"`
	Mitigations    []string      `json:"mitigations,omitempty"`
	Examples       []string      `json:"examples,omitempty"`
	Indicators     []string      `json:"indicators,omitempty"`
	Notes          []string      `json:"notes,omitempty"`
	AlternateTerms []string      `json:"alternate_terms,omitempty"`
	Weaknesses     []string      `json:"weaknesses,omitempty"`
	Taxonomy       []Taxonomy    `json:"taxonomy,omitempty"`
	References     []string      `json:"references,omitempty"`
	Members        []string      `json:"members,omitempty"`
	Summary        string        `json:"summary,omitempty"`
	Objective      string        `json:"objective,omitempty"`
}

type Relationship struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Description string `json:"description,omitempty"`
}

type SearchQuery struct {
	Text        string
	Kind        Kind
	Status      string
	Abstraction string
	Weakness    string
	AttackID    string
	ExternalID  string
	Limit       int
}

type Catalog struct {
	Version            string                       `json:"version"`
	SourceURL          string                       `json:"source_url"`
	CatalogURL         string                       `json:"catalog_url"`
	SourceSHA256       string                       `json:"source_sha256"`
	Stats              map[string]any               `json:"stats"`
	Objects            []Object                     `json:"objects"`
	Relationships      []Relationship               `json:"relationships"`
	ExternalReferences map[string]ExternalReference `json:"external_references,omitempty"`

	byID       map[string]int
	byExternal map[string][]int
	bySource   map[string][]int
}

type sourceCatalog struct {
	Schema string `json:"schema"`
	Source struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		Date          string `json:"date"`
		SchemaVersion string `json:"schema_version"`
	} `json:"source"`
	Counts             map[string]any               `json:"counts"`
	Patterns           []Object                     `json:"patterns"`
	Categories         []Object                     `json:"categories"`
	Views              []Object                     `json:"views"`
	ExternalReferences map[string]ExternalReference `json:"external_references"`
}

var (
	loadOnce sync.Once
	cached   *Catalog
	loadErr  error
)

func Load() (*Catalog, error) {
	loadOnce.Do(func() { cached, loadErr = loadCatalog() })
	return cached, loadErr
}

func loadCatalog() (*Catalog, error) {
	raw, err := catalogFS.ReadFile("data/capec.json")
	if err != nil {
		return nil, err
	}
	var source sourceCatalog
	if err := json.Unmarshal(raw, &source); err != nil {
		return nil, fmt.Errorf("parse capec.json: %w", err)
	}
	c := &Catalog{
		Version: source.Source.Version, SourceURL: SourceURL, CatalogURL: CatalogURL,
		SourceSHA256: SourceSHA256, ExternalReferences: source.ExternalReferences,
		Stats: map[string]any{
			"patterns": len(source.Patterns), "categories": len(source.Categories),
			"views": len(source.Views), "external_references": len(source.ExternalReferences),
		},
		byID: map[string]int{}, byExternal: map[string][]int{}, bySource: map[string][]int{},
	}
	for key, value := range source.Counts {
		c.Stats[key] = value
	}
	for _, p := range source.Patterns {
		p.Kind = KindPattern
		p.ID = patternKey(p.ID)
		p.ExternalID = p.ID
		p.URL = "https://capec.mitre.org/data/definitions/" + p.SourceID + ".html"
		c.Objects = append(c.Objects, p)
	}
	for _, item := range source.Categories {
		item.Kind = KindCategory
		item.ID = "CAPEC-CATEGORY-" + item.ID
		item.ExternalID = item.ID
		item.Description = item.Summary
		item.URL = "https://capec.mitre.org/data/definitions/" + item.SourceID + ".html"
		c.Objects = append(c.Objects, item)
	}
	for _, item := range source.Views {
		item.Kind = KindView
		item.ID = "CAPEC-VIEW-" + item.ID
		item.ExternalID = item.ID
		item.Description = item.Objective
		item.URL = "https://capec.mitre.org/data/definitions/" + item.SourceID + ".html"
		c.Objects = append(c.Objects, item)
	}
	c.index()
	c.buildRelationships()
	return c, nil
}

func patternKey(id string) string {
	id = strings.TrimSpace(strings.ToUpper(id))
	if id == "" {
		return ""
	}
	if strings.HasPrefix(id, "CAPEC-") {
		return id
	}
	return "CAPEC-" + id
}

func (c *Catalog) index() {
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[o.ID] = i
		c.byID[strings.ToLower(o.ID)] = i
		if o.SourceID != "" {
			c.byID[o.SourceID] = i
			c.bySource[o.Kind+":"+o.SourceID] = append(c.bySource[o.Kind+":"+o.SourceID], i)
		}
		if o.ExternalID != "" {
			key := strings.ToLower(o.ExternalID)
			c.byExternal[key] = append(c.byExternal[key], i)
		}
	}
}

func (c *Catalog) buildRelationships() {
	for _, o := range c.Objects {
		if o.Kind == KindPattern {
			for _, rel := range o.Related {
				c.Relationships = append(c.Relationships, Relationship{
					ID:   o.ID + ":" + strings.ToLower(rel.Nature) + ":" + patternKey(rel.CAPECID),
					Kind: strings.ToLower(rel.Nature), Source: o.ID, Target: patternKey(rel.CAPECID),
				})
			}
			continue
		}
		for _, member := range o.Members {
			if _, ok := c.GetBySource(KindPattern, member); !ok {
				continue
			}
			c.Relationships = append(c.Relationships, Relationship{
				ID:   o.ID + ":has-member:" + patternKey(member),
				Kind: "has-member", Source: o.ID, Target: patternKey(member),
			})
		}
	}
	sort.Slice(c.Relationships, func(i, j int) bool { return c.Relationships[i].ID < c.Relationships[j].ID })
}

func (c *Catalog) Get(id string) (Object, bool) {
	if c == nil {
		return Object{}, false
	}
	key := strings.TrimSpace(id)
	lower := strings.ToLower(key)
	if i, ok := c.byID[key]; ok {
		return c.Objects[i], true
	}
	if i, ok := c.byID[lower]; ok {
		return c.Objects[i], true
	}
	if ids := c.byExternal[lower]; len(ids) > 0 {
		return c.Objects[ids[0]], true
	}
	if _, ok := c.GetBySource(KindPattern, key); ok {
		return c.GetBySource(KindPattern, key)
	}
	return Object{}, false
}

func (c *Catalog) GetBySource(kind, sourceID string) (Object, bool) {
	if c == nil {
		return Object{}, false
	}
	ids := c.bySource[kind+":"+strings.TrimSpace(sourceID)]
	if len(ids) == 0 {
		return Object{}, false
	}
	return c.Objects[ids[0]], true
}

func (c *Catalog) ByKind(kind Kind, limit int) []Object {
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if kind != "" && o.Kind != kind {
			continue
		}
		out = append(out, o)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (c *Catalog) Search(q SearchQuery) []Object {
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	status := strings.ToLower(strings.TrimSpace(q.Status))
	abstraction := strings.ToLower(strings.TrimSpace(q.Abstraction))
	weakness := strings.ToUpper(strings.TrimSpace(q.Weakness))
	attackID := normalizeAttackID(q.AttackID)
	externalID := strings.ToUpper(strings.TrimSpace(q.ExternalID))
	for _, o := range c.Objects {
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if status != "" && !strings.EqualFold(o.Status, status) {
			continue
		}
		if abstraction != "" && !strings.EqualFold(o.Abstraction, abstraction) {
			continue
		}
		if externalID != "" && !strings.EqualFold(o.ExternalID, externalID) && !strings.EqualFold(o.SourceID, externalID) {
			continue
		}
		if weakness != "" && !hasPrefixValue(o.Weaknesses, weakness) {
			continue
		}
		if attackID != "" && !hasTaxonomyID(o.Taxonomy, attackID) {
			continue
		}
		if text != "" && !objectMatchesText(o, text) {
			continue
		}
		out = append(out, o)
		if q.Limit > 0 && len(out) >= q.Limit {
			break
		}
	}
	return out
}

func (c *Catalog) Related(id string, kind string) []Relationship {
	out := make([]Relationship, 0)
	if c == nil {
		return out
	}
	o, ok := c.Get(id)
	if !ok {
		return out
	}
	for _, rel := range c.Relationships {
		if kind != "" && !strings.EqualFold(rel.Kind, kind) {
			continue
		}
		if rel.Source != o.ID && rel.Target != o.ID {
			continue
		}
		out = append(out, rel)
	}
	return out
}

func hasPrefixValue(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(strings.ToUpper(value), prefix) {
			return true
		}
	}
	return false
}

func hasTaxonomyID(values []Taxonomy, id string) bool {
	for _, value := range values {
		entry := normalizeAttackID(value.EntryID)
		if entry == id || strings.HasPrefix(entry, id+".") {
			return true
		}
	}
	return false
}

func normalizeAttackID(value string) string {
	return strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(value)), "T")
}

func objectMatchesText(o Object, text string) bool {
	for _, value := range []string{o.ID, o.SourceID, o.Name, o.Description, o.Status, o.Abstraction} {
		if strings.Contains(strings.ToLower(value), text) {
			return true
		}
	}
	for _, values := range [][]string{o.Weaknesses, o.Mitigations, o.Examples, o.Prerequisites, o.Members} {
		for _, value := range values {
			if strings.Contains(strings.ToLower(value), text) {
				return true
			}
		}
	}
	for _, item := range o.Taxonomy {
		if strings.Contains(strings.ToLower(item.EntryID+" "+item.EntryName+" "+item.Taxonomy), text) {
			return true
		}
	}
	return false
}
