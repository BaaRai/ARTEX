package fight

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/mitredata"
	"gopkg.in/yaml.v3"
)

const fightYAMLURL = "https://raw.githubusercontent.com/mitre/FiGHT/main/fight.yaml"

const (
	Version    = "3.1.0"
	SourceURL  = "https://fight.mitre.org/"
	CatalogURL = "https://github.com/mitre/FiGHT/blob/main/fight.yaml"
)

type Kind string

const (
	KindTechnique  Kind = "technique"
	KindTactic     Kind = "tactic"
	KindMitigation Kind = "mitigation"
	KindDataSource Kind = "data-source"
	KindSoftware   Kind = "software"
	KindGroup      Kind = "group"
	KindCampaign   Kind = "campaign"
	KindCaseStudy  Kind = "case-study"
	KindMatrix     Kind = "matrix"
	KindOther      Kind = "other"
)

type Detail struct {
	ID           string `json:"id,omitempty"`
	Name         string `json:"name,omitempty"`
	Description  string `json:"description,omitempty"`
	Component    string `json:"component,omitempty"`
	Detects      string `json:"detects,omitempty"`
	DataSourceID string `json:"data_source_id,omitempty"`
}

type Addendum struct {
	Name              string   `json:"name,omitempty"`
	AccessRequired    string   `json:"access_required,omitempty"`
	Platforms         []string `json:"platforms,omitempty"`
	CriticalAssets    []Detail `json:"critical_assets,omitempty"`
	Detections        []Detail `json:"detections,omitempty"`
	Preconditions     []Detail `json:"preconditions,omitempty"`
	Postconditions    []Detail `json:"postconditions,omitempty"`
	ProcedureExamples []Detail `json:"procedure_examples,omitempty"`
	References        []string `json:"references,omitempty"`
	Groups            []Detail `json:"groups,omitempty"`
	Software          []Detail `json:"software,omitempty"`
	Campaigns         []Detail `json:"campaigns,omitempty"`
}

type Object struct {
	ID                  string     `json:"id"`
	ExternalID          string     `json:"external_id"`
	Kind                Kind       `json:"kind"`
	Name                string     `json:"name"`
	Description         string     `json:"description,omitempty"`
	BLUF                string     `json:"bluf,omitempty"`
	URL                 string     `json:"url,omitempty"`
	Version             string     `json:"version,omitempty"`
	Status              string     `json:"status,omitempty"`
	TypeCode            string     `json:"type_code,omitempty"`
	AccessRequired      string     `json:"access_required,omitempty"`
	ArchitectureSegment string     `json:"architecture_segment,omitempty"`
	Subtechnique        bool       `json:"subtechnique,omitempty"`
	ParentID            string     `json:"parent_id,omitempty"`
	ParentExternalID    string     `json:"parent_external_id,omitempty"`
	Tactics             []string   `json:"tactics,omitempty"`
	TacticIDs           []string   `json:"tactic_ids,omitempty"`
	Platforms           []string   `json:"platforms,omitempty"`
	AttackID            string     `json:"attack_id,omitempty"`
	AttackURL           string     `json:"attack_url,omitempty"`
	Detections          []Detail   `json:"detections,omitempty"`
	DataSources         []string   `json:"data_sources,omitempty"`
	Mitigations         []Detail   `json:"mitigations,omitempty"`
	Groups              []Detail   `json:"groups,omitempty"`
	Software            []Detail   `json:"software,omitempty"`
	Campaigns           []Detail   `json:"campaigns,omitempty"`
	CriticalAssets      []Detail   `json:"critical_assets,omitempty"`
	Preconditions       []Detail   `json:"preconditions,omitempty"`
	Postconditions      []Detail   `json:"postconditions,omitempty"`
	ProcedureExamples   []Detail   `json:"procedure_examples,omitempty"`
	Addendums           []Addendum `json:"addendums,omitempty"`
	References          []string   `json:"references,omitempty"`
	AssociatedCampaigns []string   `json:"associated_campaigns,omitempty"`
	AssociatedGroups    []string   `json:"associated_groups,omitempty"`
	AssociatedSoftware  []string   `json:"associated_software,omitempty"`
	FirstSeen           string     `json:"first_seen,omitempty"`
	LastSeen            string     `json:"last_seen,omitempty"`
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
	CatalogURL    string         `json:"catalog_url"`
	Objects       []Object       `json:"objects"`
	Relationships []Relationship `json:"relationships"`
	Stats         map[string]any `json:"stats"`

	byID       map[string]int
	byExternal map[string][]int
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
	raw, err := mitredata.LoadFile("fight.yaml", fightYAMLURL)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse fight.yaml: %w", err)
	}
	c := &Catalog{
		Version: Version, SourceURL: SourceURL, CatalogURL: CatalogURL,
		Stats: map[string]any{}, byID: map[string]int{}, byExternal: map[string][]int{},
	}
	sections := []struct {
		key  string
		kind Kind
	}{
		{"campaigns", KindCampaign},
		{"case-studies", KindCaseStudy},
		{"data sources", KindDataSource},
		{"groups", KindGroup},
		{"mitigations", KindMitigation},
		{"software", KindSoftware},
		{"tactics", KindTactic},
		{"techniques", KindTechnique},
	}
	for _, section := range sections {
		for _, item := range listValue(root, section.key) {
			m, ok := asMap(item)
			if !ok {
				continue
			}
			c.Objects = append(c.Objects, objectFrom(section.kind, m))
		}
	}
	c.Objects = append(c.Objects, Object{
		ID: "FiGHT", ExternalID: "FiGHT", Kind: KindMatrix,
		Name: stringValue(root, "name"), Description: "MITRE FiGHT Threat Matrix",
		URL: SourceURL,
	})
	c.buildRelationships()
	c.index()
	return c, nil
}

func objectFrom(kind Kind, m map[string]any) Object {
	id := stringValue(m, "id")
	o := Object{
		ID: id, ExternalID: id, Kind: kind,
		Name: stringValue(m, "name"), Description: stringValue(m, "description"),
		BLUF: stringValue(m, "bluf"), Version: stringValue(m, "version"),
		URL: fightURL(kind, id), AccessRequired: stringValue(m, "access-required"),
		ArchitectureSegment: stringValue(m, "architecture-segment"),
		Status:              stringValue(m, "status"), TypeCode: stringValue(m, "typecode"),
		FirstSeen: stringValue(m, "first_seen"), LastSeen: stringValue(m, "last_seen"),
		Platforms:         uniqueSorted(stringSlice(m, "platforms")),
		References:        stringSlice(m, "references"),
		CriticalAssets:    detailList(m, "criticalassets", "id"),
		Preconditions:     detailList(m, "preconditions", "id"),
		Postconditions:    detailList(m, "postconditions", "id"),
		ProcedureExamples: detailList(m, "procedureexamples", "id"),
	}
	if kind == KindTechnique {
		o.Subtechnique = stringValue(m, "subtechnique-of") != ""
		o.ParentID = stringValue(m, "subtechnique-of")
		o.TacticIDs = uniqueSorted(stringSlice(m, "tactics"))
		o.Tactics = append([]string{}, o.TacticIDs...)
		o.Detections = detailList(m, "detections", "fgdsid")
		o.Mitigations = detailList(m, "mitigations", "fgmid", "id")
		o.Groups = detailList(m, "groups", "fggid", "id")
		o.Software = detailList(m, "software", "fgsid", "id")
		o.Campaigns = detailList(m, "campaigns", "fgcid", "id")
		for _, item := range listValue(m, "addendums") {
			am, ok := asMap(item)
			if !ok {
				continue
			}
			o.Addendums = append(o.Addendums, Addendum{
				Name: stringValue(am, "name"), AccessRequired: stringValue(am, "access-required"),
				Platforms:         uniqueSorted(stringSlice(am, "platforms")),
				CriticalAssets:    detailList(am, "criticalassets", "id"),
				Detections:        detailList(am, "detections", "fgdsid"),
				Preconditions:     detailList(am, "preconditions", "id"),
				Postconditions:    detailList(am, "postconditions", "id"),
				ProcedureExamples: detailList(am, "procedureexamples", "id"),
				References:        stringSlice(am, "references"),
				Groups:            detailList(am, "groups", "fggid", "id"),
				Software:          detailList(am, "software", "fgsid", "id"),
				Campaigns:         detailList(am, "campaigns", "fgcid", "id"),
			})
		}
		for _, d := range o.Detections {
			if d.DataSourceID != "" {
				o.DataSources = appendUnique(o.DataSources, d.DataSourceID)
			}
		}
		sort.Strings(o.DataSources)
		o.AttackID, o.AttackURL = attackRef(o.ID, o.TypeCode, o.ParentID)
	}
	if kind == KindDataSource {
		for _, techniqueID := range stringSlice(m, "techniques") {
			o.Campaigns = appendUniqueDetail(o.Campaigns, Detail{ID: techniqueID})
		}
		o.ParentID = stringValue(m, "component-of")
	}
	if kind == KindGroup || kind == KindSoftware || kind == KindCampaign {
		for _, item := range listValue(m, "techniques") {
			tm, ok := asMap(item)
			if !ok {
				continue
			}
			o.Campaigns = appendUniqueDetail(o.Campaigns, Detail{
				ID: stringValue(tm, "id"), Name: stringValue(tm, "name"), Description: stringValue(tm, "use"),
			})
		}
	}
	if assoc, ok := asMap(m["associated"]); ok {
		o.AssociatedCampaigns = uniqueSorted(stringSlice(assoc, "campaigns"))
		o.AssociatedGroups = uniqueSorted(stringSlice(assoc, "groups"))
		o.AssociatedSoftware = uniqueSorted(stringSlice(assoc, "software"))
	}
	return o
}

func fightURL(kind Kind, id string) string {
	if id == "" {
		return SourceURL
	}
	segment := map[Kind]string{
		KindTechnique: "techniques", KindTactic: "tactics", KindMitigation: "mitigations",
		KindDataSource: "data sources", KindSoftware: "software", KindGroup: "groups",
		KindCampaign: "campaigns", KindCaseStudy: "case-studies",
	}[kind]
	if segment == "" {
		return SourceURL
	}
	return SourceURL + segment + "/" + url.PathEscape(id) + "/"
}

func attackRef(id, typecode, parent string) (string, string) {
	base := id
	if !strings.HasPrefix(base, "FGT") {
		return "", ""
	}
	if typecode == "fight_subtechnique_to_attack_technique" {
		base = parent
	} else if !strings.HasPrefix(typecode, "attack_") {
		return "", ""
	}
	attackID := "T" + strings.TrimPrefix(base, "FGT")
	if attackID == "T" {
		return "", ""
	}
	return attackID, "https://attack.mitre.org/techniques/" + strings.ReplaceAll(attackID, ".", "/") + "/"
}

func (c *Catalog) buildRelationships() {
	seen := map[string]bool{}
	add := func(kind, source, target, description string) {
		if source == "" || target == "" {
			return
		}
		key := kind + "|" + source + "|" + target
		if seen[key] {
			return
		}
		seen[key] = true
		c.Relationships = append(c.Relationships, Relationship{
			ID: fmt.Sprintf("%s:%s:%s", kind, source, target), Kind: kind,
			Source: source, Target: target, Description: description,
		})
	}
	for _, o := range c.Objects {
		switch o.Kind {
		case KindTechnique:
			for _, tacticID := range o.TacticIDs {
				add("at-tactic", o.ID, tacticID, "")
			}
			for _, parentID := range []string{o.ParentID} {
				if parentID != "" {
					add("subtechnique-of", o.ID, parentID, "")
				}
			}
			for _, m := range o.Mitigations {
				add("mitigated-by", o.ID, m.ID, m.Description)
			}
			for _, d := range o.Detections {
				add("detected-by", o.ID, d.DataSourceID, d.Detects)
			}
			for _, g := range o.Groups {
				add("used-by", o.ID, g.ID, g.Description)
			}
			for _, s := range o.Software {
				add("used-by", o.ID, s.ID, s.Description)
			}
			for _, cmp := range o.Campaigns {
				add("used-by", o.ID, cmp.ID, cmp.Description)
			}
			for _, a := range o.Addendums {
				for _, d := range a.Detections {
					add("detected-by", o.ID, d.DataSourceID, d.Detects)
				}
				for _, m := range a.Campaigns {
					add("used-by", o.ID, m.ID, m.Description)
				}
			}
		case KindMitigation:
			for _, item := range listValue(map[string]any{"techniques": stringSliceFromDetails(o.Mitigations)}, "techniques") {
				if id, ok := item.(string); ok {
					add("mitigated-by", id, o.ID, "")
				}
			}
		case KindDataSource:
			if o.ParentID != "" {
				add("component-of", o.ID, o.ParentID, "")
			}
			for _, target := range o.TechniqueIDs() {
				add("detected-by", target, o.ID, "")
			}
		case KindGroup, KindSoftware, KindCampaign, KindCaseStudy:
			for _, target := range o.TechniqueIDs() {
				add("used-by", target, o.ID, "")
			}
			for _, id := range o.AssociatedCampaigns {
				add("associated-with", o.ID, id, "")
			}
			for _, id := range o.AssociatedGroups {
				add("associated-with", o.ID, id, "")
			}
			for _, id := range o.AssociatedSoftware {
				add("associated-with", o.ID, id, "")
			}
		}
	}
}

func (o Object) TechniqueIDs() []string {
	out := make([]string, 0, len(o.Campaigns))
	for _, d := range o.Campaigns {
		if d.ID != "" {
			out = append(out, d.ID)
		}
	}
	return uniqueSorted(out)
}

func stringSliceFromDetails(in []Detail) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		if d.ID != "" {
			out = append(out, d.ID)
		}
	}
	return out
}

func (c *Catalog) index() {
	c.byID = make(map[string]int, len(c.Objects))
	c.byExternal = map[string][]int{}
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[o.ID] = i
		if o.ExternalID != "" {
			c.byID[o.ExternalID] = i
			key := strings.ToLower(o.ExternalID)
			c.byExternal[key] = append(c.byExternal[key], i)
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
			if c.Objects[child].AttackID == "" {
				c.Objects[child].AttackID, c.Objects[child].AttackURL = attackRef(c.Objects[child].ID, c.Objects[child].TypeCode, rel.Target)
			}
		}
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
	subtechniques, addendums, detections := 0, 0, 0
	for _, o := range c.Objects {
		if o.Subtechnique {
			subtechniques++
		}
		addendums += len(o.Addendums)
		detections += len(o.Detections)
	}
	c.Stats["subtechniques"] = subtechniques
	c.Stats["addendums"] = addendums
	c.Stats["detections"] = detections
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
	Status     string
	TypeCode   string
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
		if q.Status != "" && !strings.EqualFold(o.Status, q.Status) {
			continue
		}
		if q.TypeCode != "" && !strings.EqualFold(o.TypeCode, q.TypeCode) {
			continue
		}
		if q.Tactic != "" && !c.matchesTactic(o, q.Tactic) {
			continue
		}
		description := strings.Join([]string{o.Name, o.Description, o.BLUF, o.ExternalID, o.AttackID, o.Status, o.TypeCode}, " ")
		if needle != "" && !strings.Contains(strings.ToLower(description), needle) {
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
	if cached == nil {
		return matchesTacticIDs(o, tactic)
	}
	return cached.matchesTactic(o, tactic)
}

func (c *Catalog) matchesTactic(o Object, tactic string) bool {
	if c == nil {
		return matchesTacticIDs(o, tactic)
	}
	if matchesTacticIDs(o, tactic) {
		return true
	}
	if t, ok := c.Get(tactic); ok && t.Kind == KindTactic {
		return matchesTacticIDs(o, t.ID)
	}
	return false
}

func matchesTacticIDs(o Object, tactic string) bool {
	if strings.TrimSpace(tactic) == "" {
		return true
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

func (c *Catalog) relatedObjects(id, kind, direction string) []Object {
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

func (c *Catalog) MitigationsForTechnique(id string) []Object {
	return c.relatedObjects(id, "mitigated-by", "target")
}
func (c *Catalog) TechniquesForMitigation(id string) []Object {
	return c.relatedObjects(id, "mitigated-by", "source")
}
func (c *Catalog) DataSourcesForTechnique(id string) []Object {
	return c.relatedObjects(id, "detected-by", "target")
}
func (c *Catalog) TechniquesForDataSource(id string) []Object {
	return c.relatedObjects(id, "detected-by", "source")
}
func (c *Catalog) GroupsForTechnique(id string) []Object {
	return c.relatedObjects(id, "used-by", "target")
}
func (c *Catalog) TechniquesForGroup(id string) []Object {
	return c.relatedObjects(id, "used-by", "source")
}
func (c *Catalog) CampaignsForTechnique(id string) []Object {
	return c.relatedObjects(id, "used-by", "target")
}
func (c *Catalog) TechniquesForCampaign(id string) []Object {
	return c.relatedObjects(id, "used-by", "source")
}
func (c *Catalog) SoftwareForTechnique(id string) []Object {
	return c.relatedObjects(id, "used-by", "target")
}
func (c *Catalog) TechniquesForSoftware(id string) []Object {
	return c.relatedObjects(id, "used-by", "source")
}

func (c *Catalog) Tactics() []Object     { return c.ByKind(KindTactic, 0) }
func (c *Catalog) Techniques() []Object  { return c.ByKind(KindTechnique, 0) }
func (c *Catalog) Mitigations() []Object { return c.ByKind(KindMitigation, 0) }
func (c *Catalog) DataSources() []Object { return c.ByKind(KindDataSource, 0) }
func (c *Catalog) Groups() []Object      { return c.ByKind(KindGroup, 0) }
func (c *Catalog) Campaigns() []Object   { return c.ByKind(KindCampaign, 0) }
func (c *Catalog) Software() []Object    { return c.ByKind(KindSoftware, 0) }
func (c *Catalog) CaseStudies() []Object { return c.ByKind(KindCaseStudy, 0) }

func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, value := range m {
			if key, ok := k.(string); ok {
				out[key] = value
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func listValue(m map[string]any, key string) []any {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if list, ok := v.([]any); ok {
		return list
	}
	if list, ok := v.([]string); ok {
		out := make([]any, len(list))
		for i, item := range list {
			out[i] = item
		}
		return out
	}
	return nil
}

func stringValue(m map[string]any, key string) string {
	return scalarString(m[key])
}

func scalarString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func stringSlice(m map[string]any, key string) []string {
	out := make([]string, 0)
	for _, item := range listValue(m, key) {
		if value := scalarString(item); value != "" {
			out = append(out, value)
		}
	}
	return uniqueSorted(out)
}

func detailList(m map[string]any, key string, idKeys ...string) []Detail {
	out := make([]Detail, 0)
	for _, item := range listValue(m, key) {
		dm, ok := asMap(item)
		if !ok {
			continue
		}
		d := Detail{
			Name: stringValue(dm, "name"), Description: stringValue(dm, "description"),
			Component: stringValue(dm, "component"), Detects: stringValue(dm, "detects"),
			DataSourceID: stringValue(dm, "fgdsid"),
		}
		for _, idKey := range idKeys {
			if d.ID == "" {
				d.ID = stringValue(dm, idKey)
			}
		}
		if d.ID == "" {
			d.ID = d.DataSourceID
		}
		if d.ID != "" || d.Name != "" || d.Description != "" {
			out = append(out, d)
		}
	}
	return out
}

func appendUniqueDetail(in []Detail, d Detail) []Detail {
	for _, existing := range in {
		if existing.ID == d.ID {
			return in
		}
	}
	return append(in, d)
}

func appendUnique(in []string, value string) []string {
	if strings.TrimSpace(value) == "" {
		return in
	}
	for _, existing := range in {
		if existing == value {
			return in
		}
	}
	return append(in, value)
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
