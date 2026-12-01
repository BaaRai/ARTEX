package atlas

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/stix-atlas.json
var bundleFS embed.FS

const (
	Version   = "2026.10"
	SourceURL = "https://atlas.mitre.org/"
	BundleURL = "https://github.com/mitre-atlas/atlas-data/releases/download/v2026.10/stix-atlas.json"
)

type Kind string

const (
	KindTechnique  Kind = "technique"
	KindTactic     Kind = "tactic"
	KindMitigation Kind = "mitigation"
	KindCaseStudy  Kind = "case-study"
	KindEntity     Kind = "entity"
	KindSoftware   Kind = "software"
	KindMatrix     Kind = "matrix"
	KindCollection Kind = "collection"
	KindOther      Kind = "other"
)

type Object struct {
	ID               string   `json:"id"`
	STIXType         string   `json:"stix_type"`
	Kind             Kind     `json:"kind"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	ExternalID       string   `json:"external_id,omitempty"`
	URL              string   `json:"url,omitempty"`
	AttackID         string   `json:"attack_id,omitempty"`
	AttackURL        string   `json:"attack_url,omitempty"`
	Shortname        string   `json:"shortname,omitempty"`
	Version          string   `json:"version,omitempty"`
	Revoked          bool     `json:"revoked,omitempty"`
	Deprecated       bool     `json:"deprecated,omitempty"`
	Subtechnique     bool     `json:"subtechnique,omitempty"`
	ParentID         string   `json:"parent_id,omitempty"`
	ParentExternalID string   `json:"parent_external_id,omitempty"`
	Tactics          []string `json:"tactics,omitempty"`
	TacticIDs        []string `json:"tactic_ids,omitempty"`
	Platforms        []string `json:"platforms,omitempty"`
	Domains          []string `json:"domains,omitempty"`
	Aliases          []string `json:"aliases,omitempty"`
}

type Relationship struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Description string `json:"description,omitempty"`
}

type Catalog struct {
	Version       string         `json:"version"`
	SourceURL     string         `json:"source_url"`
	BundleURL     string         `json:"bundle_url"`
	Objects       []Object       `json:"objects"`
	Relationships []Relationship `json:"relationships"`
	Stats         map[string]any `json:"stats"`

	byID       map[string]int
	byExternal map[string][]int
	tacticIDs  map[string]string
}

type externalRef struct {
	SourceName string `json:"source_name"`
	ExternalID string `json:"external_id"`
	URL        string `json:"url"`
}

type killChainPhase struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

type stixObject struct {
	ID           string           `json:"id"`
	Type         string           `json:"type"`
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Revoked      bool             `json:"revoked"`
	Deprecated   bool             `json:"x_mitre_deprecated"`
	ExternalRefs []externalRef    `json:"external_references"`
	KillChains   []killChainPhase `json:"kill_chain_phases"`
	Shortname    string           `json:"x_mitre_shortname"`
	Subtechnique bool             `json:"x_mitre_is_subtechnique"`
	Platforms    []string         `json:"x_mitre_platforms"`
	Domains      []string         `json:"x_mitre_domains"`
	Aliases      []string         `json:"aliases"`
	MitreAliases []string         `json:"x_mitre_aliases"`
	Version      string           `json:"x_mitre_version"`
}

type stixBundle struct {
	Type    string            `json:"type"`
	Objects []json.RawMessage `json:"objects"`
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

func loadCatalog() (*Catalog, error) {
	raw, err := bundleFS.ReadFile("data/stix-atlas.json")
	if err != nil {
		return nil, err
	}
	var bundle stixBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("parse stix-atlas.json: %w", err)
	}
	c := &Catalog{
		Version: Version, SourceURL: SourceURL, BundleURL: BundleURL,
		Stats: map[string]any{}, byID: map[string]int{}, byExternal: map[string][]int{},
		tacticIDs: map[string]string{},
	}
	for _, item := range bundle.Objects {
		var obj stixObject
		if err := json.Unmarshal(item, &obj); err != nil || obj.ID == "" {
			continue
		}
		if obj.Type == "relationship" {
			var rel struct {
				ID          string `json:"id"`
				Kind        string `json:"relationship_type"`
				Source      string `json:"source_ref"`
				Target      string `json:"target_ref"`
				Description string `json:"description"`
				Revoked     bool   `json:"revoked"`
			}
			if err := json.Unmarshal(item, &rel); err != nil || rel.Revoked {
				continue
			}
			c.Relationships = append(c.Relationships, Relationship{
				ID: rel.ID, Kind: rel.Kind, Source: rel.Source, Target: rel.Target,
				Description: rel.Description,
			})
			continue
		}
		atlasID, atlasURL, attackID, attackURL := objectRefs(obj.ExternalRefs)
		tactics := []string{}
		for _, phase := range obj.KillChains {
			if phase.KillChainName == "mitre-atlas" && phase.PhaseName != "" {
				tactics = append(tactics, phase.PhaseName)
			}
		}
		if kindForType(obj.Type) == KindCollection && obj.Version != "" {
			c.Version = obj.Version
		}
		o := Object{
			ID: obj.ID, STIXType: obj.Type, Kind: kindForType(obj.Type),
			Name: obj.Name, Description: obj.Description, ExternalID: atlasID, URL: atlasURL,
			AttackID: attackID, AttackURL: attackURL, Shortname: obj.Shortname, Version: obj.Version,
			Revoked: obj.Revoked, Deprecated: obj.Deprecated, Subtechnique: obj.Subtechnique,
			Tactics: uniqueSorted(tactics), Platforms: uniqueSorted(obj.Platforms),
			Domains: uniqueSorted(obj.Domains), Aliases: uniqueSorted(append(obj.Aliases, obj.MitreAliases...)),
		}
		c.Objects = append(c.Objects, o)
	}
	c.index()
	return c, nil
}

func objectRefs(refs []externalRef) (string, string, string, string) {
	var atlasID, atlasURL, attackID, attackURL string
	for _, ref := range refs {
		switch ref.SourceName {
		case "mitre-atlas":
			atlasID, atlasURL = ref.ExternalID, ref.URL
		case "mitre-attack":
			attackID, attackURL = ref.ExternalID, ref.URL
		}
	}
	return atlasID, atlasURL, attackID, attackURL
}

func kindForType(stixType string) Kind {
	switch stixType {
	case "attack-pattern":
		return KindTechnique
	case "x-mitre-tactic":
		return KindTactic
	case "course-of-action":
		return KindMitigation
	case "campaign":
		return KindCaseStudy
	case "identity", "intrusion-set":
		return KindEntity
	case "tool", "malware":
		return KindSoftware
	case "x-mitre-matrix":
		return KindMatrix
	case "x-mitre-collection":
		return KindCollection
	default:
		return KindOther
	}
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func (c *Catalog) index() {
	c.byID = make(map[string]int, len(c.Objects))
	c.byExternal = map[string][]int{}
	c.tacticIDs = map[string]string{}
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[o.ID] = i
		if o.ExternalID != "" {
			c.byID[o.ExternalID] = i
			c.byExternal[strings.ToLower(o.ExternalID)] = append(c.byExternal[strings.ToLower(o.ExternalID)], i)
		}
		if o.Kind == KindTactic && o.Shortname != "" {
			c.tacticIDs[o.Shortname] = o.ExternalID
		}
	}
	for _, rel := range c.Relationships {
		if rel.Kind != "subtechnique-of" {
			continue
		}
		child, okChild := c.byID[rel.Source]
		parent, okParent := c.byID[rel.Target]
		if okChild && okParent {
			c.Objects[child].ParentID = rel.Target
			c.Objects[child].ParentExternalID = c.Objects[parent].ExternalID
		}
	}
	for i := range c.Objects {
		o := &c.Objects[i]
		for _, short := range o.Tactics {
			if id := c.tacticIDs[short]; id != "" {
				o.TacticIDs = append(o.TacticIDs, id)
			}
		}
		o.TacticIDs = uniqueSorted(o.TacticIDs)
	}
	counts := map[string]int{}
	for _, o := range c.Objects {
		counts[string(o.Kind)]++
	}
	for k, v := range counts {
		c.Stats[k] = v
	}
	c.Stats["objects"] = len(c.Objects)
	c.Stats["relationships"] = len(c.Relationships)
}

func (c *Catalog) Get(id string) (Object, bool) {
	if c == nil || strings.TrimSpace(id) == "" {
		return Object{}, false
	}
	if idx, ok := c.byID[id]; ok {
		return c.Objects[idx], true
	}
	if idxs, ok := c.byExternal[strings.ToLower(strings.TrimSpace(id))]; ok && len(idxs) > 0 {
		return c.Objects[idxs[0]], true
	}
	return Object{}, false
}

func (c *Catalog) ByKind(kind Kind, limit int) []Object {
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if kind == "" || o.Kind == kind {
			out = append(out, o)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ExternalID < out[j].ExternalID })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

type SearchQuery struct {
	Text       string
	Kind       Kind
	Tactic     string
	ExternalID string
	AttackID   string
	Limit      int
}

func (c *Catalog) Search(q SearchQuery) []Object {
	needle := strings.ToLower(strings.TrimSpace(q.Text))
	out := make([]Object, 0)
	if c == nil {
		return out
	}
	for _, o := range c.Objects {
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if q.ExternalID != "" && !strings.EqualFold(o.ExternalID, q.ExternalID) {
			continue
		}
		if q.AttackID != "" && !strings.EqualFold(o.AttackID, q.AttackID) {
			continue
		}
		if q.Tactic != "" && !MatchesTactic(o, q.Tactic) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(o.Name+" "+o.Description+" "+o.ExternalID+" "+o.AttackID), needle) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].ExternalID != out[j].ExternalID {
			return out[i].ExternalID < out[j].ExternalID
		}
		return out[i].Name < out[j].Name
	})
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out
}

func MatchesTactic(o Object, tactic string) bool {
	for _, short := range o.Tactics {
		if strings.EqualFold(short, tactic) {
			return true
		}
	}
	for _, id := range o.TacticIDs {
		if strings.EqualFold(id, tactic) {
			return true
		}
	}
	return false
}

func (c *Catalog) Related(id, kind string) []Relationship {
	out := make([]Relationship, 0)
	if c == nil {
		return out
	}
	for _, rel := range c.Relationships {
		if kind != "" && rel.Kind != kind {
			continue
		}
		if rel.Source == id || rel.Target == id {
			out = append(out, rel)
		}
	}
	return out
}

func (c *Catalog) relatedObjects(id, kind string, direction string) []Object {
	out := make([]Object, 0)
	seen := map[string]bool{}
	for _, rel := range c.Related(id, kind) {
		other := rel.Target
		if direction == "source" {
			other = rel.Source
		}
		if other == id || seen[other] {
			continue
		}
		seen[other] = true
		if o, ok := c.Get(other); ok {
			out = append(out, o)
		}
	}
	return out
}

func (c *Catalog) TechniquesForCaseStudy(id string) []Object {
	return c.relatedObjects(id, "uses", "target")
}

func (c *Catalog) CaseStudiesForTechnique(id string) []Object {
	return c.relatedObjects(id, "uses", "source")
}

func (c *Catalog) MitigationsForTechnique(id string) []Object {
	return c.relatedObjects(id, "mitigates", "source")
}

func (c *Catalog) TechniquesForMitigation(id string) []Object {
	return c.relatedObjects(id, "mitigates", "target")
}

func (c *Catalog) Tactics() []Object { return c.ByKind(KindTactic, 0) }

func (c *Catalog) CaseStudies() []Object { return c.ByKind(KindCaseStudy, 0) }

func (c *Catalog) Mitigations() []Object { return c.ByKind(KindMitigation, 0) }

func (c *Catalog) Entities() []Object { return c.ByKind(KindEntity, 0) }

func (c *Catalog) Software() []Object { return c.ByKind(KindSoftware, 0) }
