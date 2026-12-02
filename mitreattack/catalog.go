package mitreattack

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/mitredata"
)

var attackDatasets = []struct {
	name string
	url  string
}{
	{"enterprise-attack.json", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"},
	{"mobile-attack.json", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"},
	{"ics-attack.json", "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json"},
}

type Domain string

const (
	DomainEnterprise Domain = "enterprise"
	DomainMobile     Domain = "mobile"
	DomainICS        Domain = "ics"
)

type Kind string

const (
	KindTechnique         Kind = "technique"
	KindTactic            Kind = "tactic"
	KindMitigation        Kind = "mitigation"
	KindGroup             Kind = "group"
	KindSoftware          Kind = "software"
	KindCampaign          Kind = "campaign"
	KindDataSource        Kind = "data-source"
	KindDataComponent     Kind = "data-component"
	KindAnalytic          Kind = "analytic"
	KindDetectionStrategy Kind = "detection-strategy"
	KindAsset             Kind = "asset"
	KindOther             Kind = "other"
)

type Object struct {
	ID                string          `json:"id"`
	STIXType          string          `json:"stix_type"`
	Kind              Kind            `json:"kind"`
	Domain            Domain          `json:"domain"`
	Name              string          `json:"name"`
	Description       string          `json:"description"`
	ExternalID        string          `json:"external_id"`
	URL               string          `json:"url"`
	Shortname         string          `json:"shortname,omitempty"`
	Version           string          `json:"version,omitempty"`
	Revoked           bool            `json:"revoked,omitempty"`
	Deprecated        bool            `json:"deprecated,omitempty"`
	Subtechnique      bool            `json:"subtechnique,omitempty"`
	ParentID          string          `json:"parent_id,omitempty"`
	ParentExternalID  string          `json:"parent_external_id,omitempty"`
	Tactics           []string        `json:"tactics,omitempty"`
	TacticIDs         []string        `json:"tactic_ids,omitempty"`
	Platforms         []string        `json:"platforms,omitempty"`
	Aliases           []string        `json:"aliases,omitempty"`
	DataSources       []string        `json:"data_sources,omitempty"`
	Detection         string          `json:"detection,omitempty"`
	AttackSpecVersion string          `json:"attack_spec_version,omitempty"`
	LogSources        []string        `json:"log_sources,omitempty"`
	MutableElements   []string        `json:"mutable_elements,omitempty"`
	AnalyticRefs      []string        `json:"analytic_refs,omitempty"`
	Raw               json.RawMessage `json:"-"`
}

type Relationship struct {
	ID          string `json:"id"`
	Domain      Domain `json:"domain"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Description string `json:"description,omitempty"`
}

type Catalog struct {
	Objects       []Object       `json:"objects"`
	Relationships []Relationship `json:"relationships"`
	Stats         map[string]any `json:"stats"`

	byID          map[string]int
	byExternal    map[string][]int
	tacticIDs     map[Domain]map[string]string
	matrixTactics map[Domain][]string
}

type externalRef struct {
	SourceName  string `json:"source_name"`
	ExternalID  string `json:"external_id"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

type killChainPhase struct {
	KillChainName string `json:"kill_chain_name"`
	PhaseName     string `json:"phase_name"`
}

type logSourceRef struct {
	Name    string `json:"name"`
	Channel string `json:"channel"`
}

type mutableElement struct {
	Field       string `json:"field"`
	Description string `json:"description"`
}

type stixObject struct {
	ID                string           `json:"id"`
	Type              string           `json:"type"`
	Name              string           `json:"name"`
	Description       string           `json:"description"`
	Revoked           bool             `json:"revoked"`
	Deprecated        bool             `json:"x_mitre_deprecated"`
	ExternalRefs      []externalRef    `json:"external_references"`
	KillChains        []killChainPhase `json:"kill_chain_phases"`
	Shortname         string           `json:"x_mitre_shortname"`
	Subtechnique      bool             `json:"x_mitre_is_subtechnique"`
	Platforms         []string         `json:"x_mitre_platforms"`
	DataSources       []string         `json:"x_mitre_data_sources"`
	Detection         string           `json:"x_mitre_detection"`
	Aliases           []string         `json:"x_mitre_aliases"`
	Version           string           `json:"x_mitre_version"`
	AttackSpecVersion string           `json:"x_mitre_attack_spec_version"`
	LogSourceRefs     []logSourceRef   `json:"x_mitre_log_source_references"`
	MutableElements   []mutableElement `json:"x_mitre_mutable_elements"`
	AnalyticRefs      []string         `json:"x_mitre_analytic_refs"`
}

type stixBundle struct {
	Type    string            `json:"type"`
	Objects []json.RawMessage `json:"objects"`
}

type matrixObject struct {
	TacticRefs []string `json:"tactic_refs"`
}

func domainForFile(name string) Domain {
	switch {
	case strings.Contains(name, "enterprise"):
		return DomainEnterprise
	case strings.Contains(name, "mobile"):
		return DomainMobile
	case strings.Contains(name, "ics"):
		return DomainICS
	default:
		return Domain("unknown")
	}
}

func attackRef(refs []externalRef) (string, string) {
	for _, r := range refs {
		if r.SourceName == "mitre-attack" {
			return r.ExternalID, r.URL
		}
	}
	return "", ""
}

func kindForType(stixType string) Kind {
	switch stixType {
	case "attack-pattern":
		return KindTechnique
	case "x-mitre-tactic":
		return KindTactic
	case "course-of-action":
		return KindMitigation
	case "intrusion-set":
		return KindGroup
	case "malware", "tool":
		return KindSoftware
	case "campaign":
		return KindCampaign
	case "x-mitre-data-source":
		return KindDataSource
	case "x-mitre-data-component":
		return KindDataComponent
	case "x-mitre-analytic":
		return KindAnalytic
	case "x-mitre-detection-strategy":
		return KindDetectionStrategy
	case "x-mitre-asset":
		return KindAsset
	default:
		return KindOther
	}
}

var (
	loadOnce      sync.Once
	cached        *Catalog
	cachedLoadErr error
)

func Load() (*Catalog, error) {
	loadOnce.Do(func() {
		cached, cachedLoadErr = loadCatalog()
	})
	return cached, cachedLoadErr
}

func loadCatalog() (*Catalog, error) {
	c := &Catalog{
		byID: map[string]int{}, byExternal: map[string][]int{},
		tacticIDs: map[Domain]map[string]string{}, matrixTactics: map[Domain][]string{},
		Stats: map[string]any{},
	}
	detectionRefs := []Relationship{}
	for _, ds := range attackDatasets {
		raw, err := mitredata.LoadFile(ds.name, ds.url)
		if err != nil {
			return nil, err
		}
		var bundle stixBundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return nil, fmt.Errorf("parse %s: %w", ds.name, err)
		}
		domain := domainForFile(ds.name)
		for _, item := range bundle.Objects {
			var obj stixObject
			if err := json.Unmarshal(item, &obj); err != nil {
				continue
			}
			if obj.ID == "" {
				continue
			}
			if obj.Type == "x-mitre-matrix" {
				var matrix matrixObject
				if err := json.Unmarshal(item, &matrix); err == nil && len(matrix.TacticRefs) > 0 {
					c.matrixTactics[domain] = append([]string(nil), matrix.TacticRefs...)
				}
			}
			if strings.HasPrefix(obj.ID, "relationship--") {
				var rel struct {
					ID          string `json:"id"`
					Type        string `json:"relationship_type"`
					Source      string `json:"source_ref"`
					Target      string `json:"target_ref"`
					Description string `json:"description"`
					Revoked     bool   `json:"revoked"`
				}
				if err := json.Unmarshal(item, &rel); err != nil || rel.Revoked {
					continue
				}
				c.Relationships = append(c.Relationships, Relationship{
					ID: obj.ID, Domain: domain, Kind: rel.Type,
					Source: rel.Source, Target: rel.Target, Description: rel.Description,
				})
				continue
			}
			externalID, url := attackRef(obj.ExternalRefs)
			var tactics []string
			for _, phase := range obj.KillChains {
				chain := phase.KillChainName
				if (chain == "mitre-attack" || chain == "mitre-ics-attack" || chain == "mitre-mobile-attack") && phase.PhaseName != "" {
					tactics = append(tactics, phase.PhaseName)
				}
			}
			logSources := make([]string, 0, len(obj.LogSourceRefs))
			for _, ref := range obj.LogSourceRefs {
				if value := strings.TrimSpace(ref.Name + " " + ref.Channel); value != "" {
					logSources = append(logSources, value)
				}
			}
			mutable := make([]string, 0, len(obj.MutableElements))
			for _, element := range obj.MutableElements {
				if value := strings.TrimSpace(element.Field); value != "" {
					mutable = append(mutable, value)
				}
			}
			o := Object{
				ID: obj.ID, STIXType: obj.Type, Kind: kindForType(obj.Type), Domain: domain,
				Name: obj.Name, Description: obj.Description, ExternalID: externalID, URL: url,
				Shortname: obj.Shortname, Version: obj.Version, Revoked: obj.Revoked,
				Deprecated: obj.Deprecated, Subtechnique: obj.Subtechnique,
				Tactics: uniqueSorted(tactics), Platforms: uniqueSorted(obj.Platforms),
				Aliases: uniqueSorted(obj.Aliases), DataSources: uniqueSorted(obj.DataSources),
				Detection: obj.Detection, AttackSpecVersion: obj.AttackSpecVersion,
				LogSources: uniqueSorted(logSources), MutableElements: uniqueSorted(mutable),
				AnalyticRefs: uniqueSorted(obj.AnalyticRefs), Raw: item,
			}
			if o.Kind == KindDetectionStrategy {
				for _, ref := range obj.AnalyticRefs {
					detectionRefs = append(detectionRefs, Relationship{
						ID: o.ID + "->" + ref, Domain: domain, Kind: "uses-analytic",
						Source: o.ID, Target: ref,
					})
				}
			}
			c.Objects = append(c.Objects, o)
		}
	}
	c.Relationships = append(c.Relationships, detectionRefs...)
	c.index()
	return c, nil
}

func (c *Catalog) index() {
	c.byID = make(map[string]int, len(c.Objects))
	c.byExternal = map[string][]int{}
	c.tacticIDs = map[Domain]map[string]string{}
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[o.ID] = i
		c.byID[o.ExternalID] = i
		if o.ExternalID != "" {
			c.byExternal[strings.ToLower(o.ExternalID)] = append(c.byExternal[strings.ToLower(o.ExternalID)], i)
		}
		if o.Kind == KindTactic && o.Shortname != "" {
			if c.tacticIDs[o.Domain] == nil {
				c.tacticIDs[o.Domain] = map[string]string{}
			}
			c.tacticIDs[o.Domain][o.Shortname] = o.ExternalID
		}
	}
	for _, rel := range c.Relationships {
		if rel.Kind != "subtechnique-of" {
			continue
		}
		if childIdx, ok := c.byID[rel.Source]; ok {
			if parentIdx, ok := c.byID[rel.Target]; ok {
				c.Objects[childIdx].ParentID = rel.Target
				c.Objects[childIdx].ParentExternalID = c.Objects[parentIdx].ExternalID
			}
		}
	}
	for i := range c.Objects {
		o := &c.Objects[i]
		for _, short := range o.Tactics {
			if id := c.tacticIDs[o.Domain][short]; id != "" {
				o.TacticIDs = append(o.TacticIDs, id)
			}
		}
		o.TacticIDs = uniqueSorted(o.TacticIDs)
	}
	counts := map[string]int{}
	for _, o := range c.Objects {
		key := string(o.Domain) + "/" + string(o.Kind)
		counts[key]++
		counts[string(o.Kind)]++
	}
	for k, v := range counts {
		c.Stats[k] = v
	}
	c.Stats["objects"] = len(c.Objects)
	c.Stats["relationships"] = len(c.Relationships)
	c.Stats["domains"] = []Domain{DomainEnterprise, DomainMobile, DomainICS}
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

func (c *Catalog) Technique(id string) (Object, bool) {
	o, ok := c.Get(id)
	return o, ok && o.Kind == KindTechnique
}

func (c *Catalog) ByKind(kind Kind, domain Domain) []Object {
	var out []Object
	for _, o := range c.Objects {
		if o.Kind != kind || (domain != "" && o.Domain != domain) {
			continue
		}
		out = append(out, o)
	}
	return out
}

type SearchQuery struct {
	Domain     Domain
	Kind       Kind
	Tactic     string
	Text       string
	ExternalID string
	Limit      int
}

func (c *Catalog) Search(q SearchQuery) []Object {
	needle := strings.ToLower(strings.TrimSpace(q.Text))
	var out []Object
	for _, o := range c.Objects {
		if q.Domain != "" && o.Domain != q.Domain {
			continue
		}
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if q.ExternalID != "" && !strings.EqualFold(o.ExternalID, q.ExternalID) {
			continue
		}
		if q.Tactic != "" && !matchesTactic(o, q.Tactic) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(o.Name+" "+o.Description+" "+o.ExternalID), needle) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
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

func matchesTactic(o Object, tactic string) bool {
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
	var out []Relationship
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

func (c *Catalog) DomainSummary() []map[string]any {
	out := make([]map[string]any, 0, 3)
	for _, d := range []Domain{DomainEnterprise, DomainMobile, DomainICS} {
		row := map[string]any{"domain": d}
		for _, k := range []Kind{
			KindTechnique, KindTactic, KindMitigation, KindGroup, KindSoftware, KindCampaign,
			KindDataSource, KindDataComponent, KindAnalytic, KindDetectionStrategy, KindAsset, KindOther,
		} {
			row[string(k)] = 0
		}
		for _, o := range c.Objects {
			if o.Domain == d {
				row[string(o.Kind)] = row[string(o.Kind)].(int) + 1
			}
		}
		out = append(out, row)
	}
	return out
}

func (c *Catalog) Matrix(domain Domain) map[string]any {
	tactics := make([]map[string]any, 0)
	if c == nil {
		return map[string]any{"domain": domain, "tactics": tactics}
	}
	order := append([]string(nil), c.matrixTactics[domain]...)
	if len(order) == 0 {
		for _, o := range c.ByKind(KindTactic, domain) {
			order = append(order, o.ID)
		}
	}
	for _, tacticID := range order {
		tactic, ok := c.Get(tacticID)
		if !ok || tactic.Domain != domain || tactic.Kind != KindTactic {
			continue
		}
		techniques := make([]map[string]any, 0)
		for _, o := range c.Objects {
			if o.Domain != domain || o.Kind != KindTechnique || o.Subtechnique || !hasTacticID(o, tactic.ExternalID) {
				continue
			}
			subtechniques := make([]Object, 0)
			for _, sub := range c.Objects {
				if sub.Domain == domain && sub.Kind == KindTechnique && sub.Subtechnique &&
					sub.ParentID == o.ID && hasTacticID(sub, tactic.ExternalID) {
					subtechniques = append(subtechniques, sub)
				}
			}
			sort.Slice(subtechniques, func(i, j int) bool {
				return subtechniques[i].ExternalID < subtechniques[j].ExternalID
			})
			techniques = append(techniques, map[string]any{
				"technique":     o,
				"subtechniques": subtechniques,
			})
		}
		sort.Slice(techniques, func(i, j int) bool {
			left := techniques[i]["technique"].(Object)
			right := techniques[j]["technique"].(Object)
			return left.ExternalID < right.ExternalID
		})
		tactics = append(tactics, map[string]any{"tactic": tactic, "techniques": techniques})
	}
	return map[string]any{"domain": domain, "tactics": tactics}
}

func hasTacticID(o Object, id string) bool {
	for _, tacticID := range o.TacticIDs {
		if strings.EqualFold(tacticID, id) {
			return true
		}
	}
	return false
}
