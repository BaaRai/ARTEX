package emb3d

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/*.json
var bundleFS embed.FS

type Kind string

const (
	KindProperty   Kind = "property"
	KindThreat     Kind = "threat"
	KindMitigation Kind = "mitigation"
	KindIdentity   Kind = "identity"
	KindOther      Kind = "other"
)

type Object struct {
	ID               string `json:"id"`
	ExternalID       string `json:"external_id"`
	Kind             Kind   `json:"kind"`
	Name             string `json:"name"`
	Description      string `json:"description,omitempty"`
	Category         string `json:"category,omitempty"`
	Maturity         string `json:"maturity,omitempty"`
	Subproperty      bool   `json:"subproperty,omitempty"`
	ParentID         string `json:"parent_id,omitempty"`
	ParentExternalID string `json:"parent_external_id,omitempty"`
	Evidence         string `json:"evidence,omitempty"`
	CWEs             string `json:"cwes,omitempty"`
	CVEs             string `json:"cves,omitempty"`
	References       string `json:"references,omitempty"`
	IEC62443         string `json:"iec62443,omitempty"`
	URL              string `json:"url,omitempty"`
	Version          string `json:"version,omitempty"`
	SpecVersion      string `json:"spec_version,omitempty"`
}

type Relationship struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	SourceID string `json:"source_id,omitempty"`
	TargetID string `json:"target_id,omitempty"`
}

type Catalog struct {
	BundleID      string         `json:"bundle_id"`
	Objects       []Object       `json:"objects"`
	Relationships []Relationship `json:"relationships"`
	Stats         map[string]any `json:"stats"`

	byID        map[string]int
	byExternal  map[string]int
	stixToExt   map[string]string
	relBySource map[string][]int
	relByTarget map[string][]int
}

type stixBundle struct {
	ID      string            `json:"id"`
	Type    string            `json:"type"`
	Objects []json.RawMessage `json:"objects"`
}

type stixObject struct {
	Type               string `json:"type"`
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Description        string `json:"description"`
	Category           string `json:"category"`
	IsSubproperty      bool   `json:"is_subproperty"`
	Relationship       string `json:"relationship_type"`
	SourceRef          string `json:"source_ref"`
	TargetRef          string `json:"target_ref"`
	SpecVersion        string `json:"spec_version"`
	Version            string `json:"x_mitre_emb3d_version"`
	PropertyID         string `json:"x_mitre_emb3d_property_id"`
	ThreatID           string `json:"x_mitre_emb3d_threat_id"`
	MitigationID       string `json:"x_mitre_emb3d_mitigation_id"`
	ThreatCategory     string `json:"x_mitre_emb3d_threat_category"`
	ThreatMaturity     string `json:"x_mitre_emb3d_threat_maturity"`
	MitigationMaturity string `json:"x_mitre_emb3d_mitigation_maturity"`
	Evidence           string `json:"x_mitre_emb3d_threat_evidence"`
	CWEs               string `json:"x_mitre_emb3d_threat_CWEs"`
	CVEs               string `json:"x_mitre_emb3d_threat_CVEs"`
	References         string `json:"x_mitre_emb3d_mitigation_references"`
	IEC62443           string `json:"x_mitre_emb3d_mitigation_IEC_62443_mappings"`
}

var (
	loadOnce  sync.Once
	cached    *Catalog
	cachedErr error
)

func Load() (*Catalog, error) {
	loadOnce.Do(func() { cached, cachedErr = loadCatalog() })
	return cached, cachedErr
}

func loadCatalog() (*Catalog, error) {
	entries, err := bundleFS.ReadDir("data")
	if err != nil {
		return nil, err
	}
	c := &Catalog{
		Stats: map[string]any{},
		byID:  map[string]int{}, byExternal: map[string]int{}, stixToExt: map[string]string{},
		relBySource: map[string][]int{}, relByTarget: map[string][]int{},
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := bundleFS.ReadFile("data/" + entry.Name())
		if err != nil {
			return nil, err
		}
		var bundle stixBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return nil, fmt.Errorf("parse %s: %w", entry.Name(), err)
		}
		if bundle.ID != "" {
			c.BundleID = bundle.ID
		}
		for _, item := range bundle.Objects {
			var o stixObject
			if err := json.Unmarshal(item, &o); err != nil || o.ID == "" {
				continue
			}
			if o.Type == "relationship" {
				rel := Relationship{ID: o.ID, Kind: o.Relationship, Source: o.SourceRef, Target: o.TargetRef}
				c.Relationships = append(c.Relationships, rel)
				continue
			}
			obj := objectFromSTIX(o)
			c.Objects = append(c.Objects, obj)
		}
	}
	c.index()
	return c, nil
}

func objectFromSTIX(o stixObject) Object {
	obj := Object{
		ID: o.ID, Kind: kindForType(o.Type), Name: o.Name, Description: o.Description,
		Version: o.Version, SpecVersion: o.SpecVersion,
	}
	switch obj.Kind {
	case KindProperty:
		obj.ExternalID = NormalizeID(o.PropertyID)
		obj.Category = o.Category
		obj.Subproperty = o.IsSubproperty
		obj.URL = "https://emb3d.mitre.org/properties-list/" + linkAnchor(obj.ExternalID)
	case KindThreat:
		obj.ExternalID = NormalizeID(o.ThreatID)
		obj.Category = o.ThreatCategory
		obj.Maturity = o.ThreatMaturity
		obj.Evidence = o.Evidence
		obj.CWEs = o.CWEs
		obj.CVEs = o.CVEs
		obj.URL = "https://emb3d.mitre.org/threats/" + obj.ExternalID + ".html"
	case KindMitigation:
		obj.ExternalID = NormalizeID(o.MitigationID)
		obj.Maturity = o.MitigationMaturity
		obj.References = o.References
		obj.IEC62443 = o.IEC62443
		obj.URL = "https://emb3d.mitre.org/mitigations/" + obj.ExternalID + ".html"
	}
	return obj
}

func linkAnchor(id string) string {
	if id == "" {
		return ""
	}
	return "#" + strings.ToLower(id)
}

func kindForType(typ string) Kind {
	switch typ {
	case "x-mitre-emb3d-property":
		return KindProperty
	case "vulnerability":
		return KindThreat
	case "course-of-action":
		return KindMitigation
	case "identity":
		return KindIdentity
	default:
		return KindOther
	}
}

func NormalizeID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func (c *Catalog) index() {
	c.byID = make(map[string]int, len(c.Objects))
	c.byExternal = make(map[string]int, len(c.Objects))
	c.stixToExt = make(map[string]string, len(c.Objects))
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[strings.ToLower(o.ID)] = i
		if o.ExternalID != "" {
			c.byExternal[strings.ToLower(o.ExternalID)] = i
			c.stixToExt[o.ID] = o.ExternalID
		}
	}
	for i, rel := range c.Relationships {
		rel.SourceID = c.stixToExt[rel.Source]
		rel.TargetID = c.stixToExt[rel.Target]
		c.Relationships[i] = rel
		c.relBySource[strings.ToLower(rel.Source)] = append(c.relBySource[strings.ToLower(rel.Source)], i)
		c.relByTarget[strings.ToLower(rel.Target)] = append(c.relByTarget[strings.ToLower(rel.Target)], i)
	}
	for i := range c.Objects {
		o := &c.Objects[i]
		if !o.Subproperty {
			continue
		}
		for _, rel := range c.Relationships {
			if rel.Kind != "subproperty-of" || !strings.EqualFold(rel.Source, o.ID) {
				continue
			}
			o.ParentID = rel.Target
			o.ParentExternalID = c.stixToExt[rel.Target]
			break
		}
	}
	for _, o := range c.Objects {
		c.Stats[string(o.Kind)] = countKind(c.Objects, o.Kind)
	}
	c.Stats["relationships"] = len(c.Relationships)
	c.Stats["bundle"] = c.BundleID
}

func countKind(objects []Object, kind Kind) int {
	n := 0
	for _, o := range objects {
		if o.Kind == kind {
			n++
		}
	}
	return n
}

func (c *Catalog) Get(id string) (Object, bool) {
	if c == nil {
		return Object{}, false
	}
	key := strings.ToLower(strings.TrimSpace(id))
	if i, ok := c.byExternal[key]; ok {
		return c.Objects[i], true
	}
	if i, ok := c.byID[key]; ok {
		return c.Objects[i], true
	}
	return Object{}, false
}

func (c *Catalog) MustKind(id string, kind Kind) (Object, bool) {
	o, ok := c.Get(id)
	return o, ok && o.Kind == kind
}

type SearchQuery struct {
	Text       string
	Kind       Kind
	Category   string
	Maturity   string
	ExternalID string
	Limit      int
}

func (c *Catalog) Search(q SearchQuery) []Object {
	if c == nil {
		return []Object{}
	}
	needle := strings.ToLower(strings.TrimSpace(q.Text))
	category := strings.ToLower(strings.TrimSpace(q.Category))
	maturity := strings.ToLower(strings.TrimSpace(q.Maturity))
	external := NormalizeID(q.ExternalID)
	out := make([]Object, 0)
	for _, o := range c.Objects {
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if category != "" && !strings.EqualFold(o.Category, category) {
			continue
		}
		if maturity != "" && !strings.EqualFold(o.Maturity, maturity) {
			continue
		}
		if external != "" && o.ExternalID != external {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(o.Name+" "+o.Description+" "+o.ExternalID), needle) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExternalID < out[j].ExternalID })
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 25
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (c *Catalog) ByKind(kind Kind) []Object {
	return c.Search(SearchQuery{Kind: kind, Limit: 500})
}

func (c *Catalog) Related(id string, kind string) []Relationship {
	if c == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(id))
	var indexes []int
	indexes = append(indexes, c.relBySource[key]...)
	indexes = append(indexes, c.relByTarget[key]...)
	seen := map[int]bool{}
	out := make([]Relationship, 0)
	for _, idx := range indexes {
		if seen[idx] {
			continue
		}
		seen[idx] = true
		rel := c.Relationships[idx]
		if kind != "" && !strings.EqualFold(rel.Kind, kind) {
			continue
		}
		out = append(out, rel)
	}
	return out
}

func (c *Catalog) PropertyClosure(ids []string) []string {
	if c == nil {
		return []string{}
	}
	seen := map[string]bool{}
	queue := make([]string, 0, len(ids))
	for _, id := range ids {
		norm := NormalizeID(id)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		queue = append(queue, norm)
	}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		o, ok := c.Get(current)
		if !ok || o.Kind != KindProperty {
			continue
		}
		for _, rel := range c.Related(o.ID, "subproperty-of") {
			other := rel.SourceID
			if other == current {
				other = rel.TargetID
			}
			if other == "" || seen[other] {
				continue
			}
			seen[other] = true
			queue = append(queue, other)
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (c *Catalog) ThreatsForProperties(ids []string) []Object {
	if c == nil {
		return []Object{}
	}
	closure := c.PropertyClosure(ids)
	valid := map[string]bool{}
	for _, id := range closure {
		valid[strings.ToLower(id)] = true
	}
	seen := map[string]bool{}
	out := make([]Object, 0)
	for _, rel := range c.Relationships {
		if rel.Kind != "relates-to" || !valid[strings.ToLower(rel.SourceID)] {
			continue
		}
		o, ok := c.Get(rel.TargetID)
		if !ok || o.Kind != KindThreat || seen[o.ExternalID] {
			continue
		}
		seen[o.ExternalID] = true
		out = append(out, o)
	}
	sortObjects(out)
	return out
}

func (c *Catalog) PropertiesForThreat(id string) []Object {
	if c == nil {
		return []Object{}
	}
	threat, ok := c.MustKind(id, KindThreat)
	if !ok {
		return []Object{}
	}
	seen := map[string]bool{}
	out := make([]Object, 0)
	for _, rel := range c.Relationships {
		if rel.Kind != "relates-to" || !strings.EqualFold(rel.TargetID, threat.ExternalID) {
			continue
		}
		o, ok := c.Get(rel.SourceID)
		if !ok || o.Kind != KindProperty || seen[o.ExternalID] {
			continue
		}
		seen[o.ExternalID] = true
		out = append(out, o)
	}
	sortObjects(out)
	return out
}

func (c *Catalog) MitigationsForThreat(id string) []Object {
	if c == nil {
		return []Object{}
	}
	threat, ok := c.MustKind(id, KindThreat)
	if !ok {
		return []Object{}
	}
	seen := map[string]bool{}
	out := make([]Object, 0)
	for _, rel := range c.Relationships {
		if rel.Kind != "mitigates" || !strings.EqualFold(rel.TargetID, threat.ExternalID) {
			continue
		}
		o, ok := c.Get(rel.SourceID)
		if !ok || o.Kind != KindMitigation || seen[o.ExternalID] {
			continue
		}
		seen[o.ExternalID] = true
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Maturity != out[j].Maturity {
			return out[i].Maturity < out[j].Maturity
		}
		return out[i].ExternalID < out[j].ExternalID
	})
	return out
}

func sortObjects(objects []Object) {
	sort.Slice(objects, func(i, j int) bool { return objects[i].ExternalID < objects[j].ExternalID })
}

func (c *Catalog) CategorySummary() []map[string]any {
	categories := map[string]map[string]any{}
	for _, o := range c.Objects {
		if o.Kind != KindProperty && o.Kind != KindThreat {
			continue
		}
		category := o.Category
		if category == "" {
			category = "other"
		}
		if categories[category] == nil {
			categories[category] = map[string]any{"category": category, "property": 0, "threat": 0}
		}
		categories[category][string(o.Kind)] = categories[category][string(o.Kind)].(int) + 1
	}
	out := make([]map[string]any, 0, len(categories))
	for _, row := range categories {
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["category"]) < fmt.Sprint(out[j]["category"]) })
	return out
}
