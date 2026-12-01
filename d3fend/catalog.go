package d3fend

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/mitredata"
)

//go:embed data/d3fend.csv
var dataFS embed.FS

const (
	d3fendJSONURL     = "https://d3fend.mitre.org/ontologies/d3fend.json"
	d3fendMappingsURL = "https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.csv"
)

const (
	Version   = "1.6.0"
	SourceURL = "https://d3fend.mitre.org/resources/ontology/"
)

type Kind string

const (
	KindTactic    Kind = "tactic"
	KindTechnique Kind = "technique"
	KindArtifact  Kind = "artifact"
	KindOffensive Kind = "offensive-technique"
	KindControl   Kind = "control"
	KindReference Kind = "reference"
	KindProcedure Kind = "procedure"
	KindProperty  Kind = "object-property"
	KindOther     Kind = "other"
)

type Object struct {
	ID          string   `json:"id"`
	IRI         string   `json:"iri,omitempty"`
	ExternalID  string   `json:"external_id,omitempty"`
	Kind        Kind     `json:"kind"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Article     string   `json:"article,omitempty"`
	Synonyms    []string `json:"synonyms,omitempty"`
	References  []string `json:"references,omitempty"`
	Parents     []string `json:"parents,omitempty"`
	Tactic      string   `json:"tactic,omitempty"`
	Level0      string   `json:"level0,omitempty"`
	Level1      string   `json:"level1,omitempty"`
}

type Relation struct {
	Source     string `json:"source"`
	Predicate  string `json:"predicate"`
	Target     string `json:"target"`
	SourceName string `json:"source_name,omitempty"`
	TargetName string `json:"target_name,omitempty"`
	Origin     string `json:"origin"`
}

type MappingRow struct {
	QueryTechnique       string `json:"query_technique"`
	TopTechnique         string `json:"top_technique"`
	Tactic               string `json:"tactic"`
	DefensiveTechnique   string `json:"defensive_technique"`
	DefensiveArtifact    string `json:"defensive_artifact"`
	OffensiveArtifact    string `json:"offensive_artifact"`
	OffensiveTechnique   string `json:"offensive_technique"`
	AttackID             string `json:"attack_id"`
	Framework            string `json:"framework"`
	OffensiveTactic      string `json:"offensive_tactic"`
	DefensiveTechniqueID string `json:"defensive_technique_id,omitempty"`
	OffensiveTechniqueID string `json:"offensive_technique_id,omitempty"`
}

type Catalog struct {
	Version       string         `json:"version"`
	SourceURL     string         `json:"source_url"`
	ReleaseDate   string         `json:"release_date,omitempty"`
	Objects       []Object       `json:"objects"`
	Relationships []Relation     `json:"relationships"`
	Mappings      []MappingRow   `json:"mappings"`
	Stats         map[string]any `json:"stats"`

	byID            map[string]int
	byAlias         map[string]int
	relBySource     map[string][]int
	relByTarget     map[string][]int
	mappingByAttack map[string][]int
	mappingByDef    map[string][]int
	mappingByOff    map[string][]int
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
	raw, err := mitredata.LoadFile("d3fend.json", d3fendJSONURL)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Graph []map[string]any `json:"@graph"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse d3fend.json: %w", err)
	}
	c := &Catalog{
		Version: SourceVersion, SourceURL: SourceURL,
		Stats: map[string]any{}, byID: map[string]int{}, byAlias: map[string]int{},
		relBySource: map[string][]int{}, relByTarget: map[string][]int{},
		mappingByAttack: map[string][]int{}, mappingByDef: map[string][]int{}, mappingByOff: map[string][]int{},
	}
	rawByID := make(map[string]map[string]any, len(doc.Graph))
	for _, node := range doc.Graph {
		if iri := stringValue(node["@id"]); iri != "" {
			rawByID[iri] = node
		}
	}
	for _, node := range doc.Graph {
		iri := stringValue(node["@id"])
		if iri == "" || strings.HasPrefix(iri, "_:") {
			continue
		}
		if stringValue(node["@type"]) == "owl:Ontology" {
			c.ReleaseDate = stringValue(node["d3f:release-date"])
			if v := stringValue(node["owl:versionInfo"]); v != "" {
				c.Version = v
			}
			continue
		}
		obj := objectFromNode(iri, node, rawByID)
		if obj.ID == "" {
			continue
		}
		c.Objects = append(c.Objects, obj)
	}
	c.indexAliases()
	c.applyTechniqueSheet()
	c.indexAliases()
	rawRelations := c.rawRelations(doc.Graph, rawByID)
	c.resolveRelations(rawRelations)
	c.loadMappings()
	c.index()
	return c, nil
}

const SourceVersion = Version

type rawRelation struct {
	SourceIRI string
	Predicate string
	TargetIRI string
	Origin    string
}

func objectFromNode(iri string, node map[string]any, rawByID map[string]map[string]any) Object {
	types := stringList(node["@type"])
	external := firstNonEmpty(stringValue(node["d3f:d3fend-id"]), stringValue(node["d3f:attack-id"]))
	base := localID(iri)
	id := external
	if id == "" {
		id = base
	}
	obj := Object{
		ID: id, IRI: iri, ExternalID: external,
		Name:        firstNonEmpty(stringValue(node["rdfs:label"]), base),
		Description: stringValue(node["d3f:definition"]),
		Article:     stringValue(node["d3f:kb-article"]),
		Synonyms:    uniqueSorted(append(stringList(node["d3f:synonym"]), stringList(node["skos:altLabel"])...)),
		References:  refValues(node["d3f:kb-reference"]),
		Kind:        classify(iri, types, ancestorIRIs(iri, rawByID), external, stringValue(node["d3f:attack-id"])),
	}
	for _, parent := range refValues(node["rdfs:subClassOf"]) {
		if !strings.HasPrefix(parent, "_:") {
			obj.Parents = append(obj.Parents, localID(parent))
		}
	}
	obj.Parents = uniqueSorted(obj.Parents)
	return obj
}

func classify(iri string, types []string, ancestors map[string]bool, d3ID, attackID string) Kind {
	for _, typ := range types {
		switch localID(typ) {
		case "DefensiveTactic", "OffensiveTactic", "SPARTATactic", "ATTACKEnterpriseTactic":
			return KindTactic
		case "NISTControl", "CCIControl":
			return KindControl
		case "Procedure":
			return KindProcedure
		case "ObjectProperty", "DatatypeProperty", "AnnotationProperty":
			return KindProperty
		}
		if strings.HasSuffix(localID(typ), "Reference") && localID(typ) != "Reference" {
			return KindReference
		}
	}
	if attackID != "" || isAttackID(localID(iri)) {
		return KindOffensive
	}
	if ancestors["d3f:DefensiveTechnique"] || ancestors["d3f:CyberTechnique"] && d3ID != "" {
		return KindTechnique
	}
	if ancestors["d3f:DefensiveTactic"] || ancestors["d3f:OffensiveTactic"] {
		return KindTactic
	}
	if ancestors["d3f:Artifact"] || ancestors["d3f:DigitalInformationBearer"] {
		return KindArtifact
	}
	if d3ID != "" {
		return KindTechnique
	}
	return KindOther
}

func isAttackID(id string) bool {
	if len(id) < 3 {
		return false
	}
	switch id[0] {
	case 'T', 'G', 'S', 'P':
		for _, r := range id[1:] {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func ancestorIRIs(iri string, rawByID map[string]map[string]any) map[string]bool {
	out := map[string]bool{}
	queue := []string{iri}
	seen := map[string]bool{iri: true}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		node, ok := rawByID[current]
		if !ok {
			continue
		}
		for _, parent := range refValues(node["rdfs:subClassOf"]) {
			if parent == "" || seen[parent] {
				continue
			}
			seen[parent] = true
			if strings.HasPrefix(parent, "_:") {
				continue
			}
			out[parent] = true
			queue = append(queue, parent)
		}
	}
	return out
}

func (c *Catalog) rawRelations(graph []map[string]any, rawByID map[string]map[string]any) []rawRelation {
	out := make([]rawRelation, 0)
	metadata := map[string]bool{
		"d3f:d3fend-id": true, "d3f:attack-id": true, "d3f:definition": true,
		"d3f:kb-article": true, "d3f:kb-reference": true, "d3f:synonym": true,
		"d3f:display-order": true, "d3f:display-priority": true, "d3f:display-baseurl": true,
		"d3f:release-date": true, "d3f:archived-at": true, "d3f:comments": true,
	}
	for _, node := range graph {
		source := stringValue(node["@id"])
		if source == "" || strings.HasPrefix(source, "_:") {
			continue
		}
		for _, parent := range refValues(node["rdfs:subClassOf"]) {
			restriction, ok := rawByID[parent]
			if !ok || stringValue(restriction["@type"]) != "owl:Restriction" {
				continue
			}
			property := firstRef(restriction["owl:onProperty"])
			target := firstNonEmpty(firstRef(restriction["owl:someValuesFrom"]), firstRef(restriction["owl:allValuesFrom"]), firstRef(restriction["owl:hasValue"]))
			if property == "" || target == "" {
				continue
			}
			out = append(out, rawRelation{SourceIRI: source, Predicate: localID(property), TargetIRI: target, Origin: "restriction"})
		}
		for key, value := range node {
			if !strings.HasPrefix(key, "d3f:") || metadata[key] {
				continue
			}
			for _, target := range refValues(value) {
				if target == "" || strings.HasPrefix(target, "_:") {
					continue
				}
				out = append(out, rawRelation{SourceIRI: source, Predicate: localID(key), TargetIRI: target, Origin: "assertion"})
			}
		}
	}
	return out
}

func (c *Catalog) resolveRelations(raw []rawRelation) {
	seen := map[string]bool{}
	for _, rel := range raw {
		src, ok := c.Get(rel.SourceIRI)
		if !ok {
			continue
		}
		tgt, ok := c.Get(rel.TargetIRI)
		if !ok {
			continue
		}
		key := strings.ToLower(src.ID + "|" + rel.Predicate + "|" + tgt.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
		c.Relationships = append(c.Relationships, Relation{
			Source: src.ID, Predicate: rel.Predicate, Target: tgt.ID,
			SourceName: src.Name, TargetName: tgt.Name, Origin: rel.Origin,
		})
	}
}

func (c *Catalog) applyTechniqueSheet() {
	raw, err := dataFS.ReadFile("data/d3fend.csv")
	if err != nil {
		return
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) < 2 {
		return
	}
	for _, row := range rows[1:] {
		if len(row) < 6 {
			continue
		}
		id := strings.TrimSpace(row[0])
		tactic := strings.TrimSpace(row[1])
		name := firstNonEmpty(strings.TrimSpace(row[2]), strings.TrimSpace(row[3]), strings.TrimSpace(row[4]))
		description := strings.TrimSpace(row[5])
		if id == "" {
			continue
		}
		if idx, ok := c.byAlias[strings.ToLower(id)]; ok {
			o := &c.Objects[idx]
			o.Kind = KindTechnique
			o.ExternalID = id
			o.Name = firstNonEmpty(o.Name, name)
			o.Description = firstNonEmpty(o.Description, description)
			o.Tactic = tactic
			o.Level0 = strings.TrimSpace(row[3])
			o.Level1 = strings.TrimSpace(row[4])
			continue
		}
		c.Objects = append(c.Objects, Object{
			ID: id, ExternalID: id, Kind: KindTechnique, Name: name,
			Description: description, Tactic: tactic,
			Level0: strings.TrimSpace(row[3]), Level1: strings.TrimSpace(row[4]),
		})
	}
}

func (c *Catalog) indexAliases() {
	c.byID = make(map[string]int, len(c.Objects))
	c.byAlias = make(map[string]int, len(c.Objects)*3)
	for i := range c.Objects {
		o := &c.Objects[i]
		c.byID[strings.ToLower(o.ID)] = i
		c.addAlias(o.ID, i)
		c.addAlias(o.ExternalID, i)
		c.addAlias(o.IRI, i)
		c.addAlias(localID(o.IRI), i)
		c.addAlias(NameKey(o.Name), i)
	}
	for i := range c.Objects {
		o := &c.Objects[i]
		for _, alias := range o.Synonyms {
			c.addAlias(alias, i)
		}
	}
}

func (c *Catalog) addAlias(alias string, idx int) {
	key := strings.ToLower(strings.TrimSpace(alias))
	if key == "" {
		return
	}
	if _, exists := c.byAlias[key]; !exists {
		c.byAlias[key] = idx
	}
}

func NameKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func (c *Catalog) loadMappings() {
	raw, err := mitredata.LoadFile("d3fend-full-mappings.csv", d3fendMappingsURL)
	if err != nil {
		return
	}
	r := csv.NewReader(strings.NewReader(string(raw)))
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if err != nil {
		return
	}
	idx := make(map[string]int, len(header))
	for i, name := range header {
		idx[name] = i
	}
	seenRelations := map[string]bool{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(row) != len(header) {
			continue
		}
		get := func(name string) string {
			i, ok := idx[name]
			if !ok || i >= len(row) {
				return ""
			}
			return strings.TrimSpace(row[i])
		}
		defTech := get("def_tech_label")
		defID := c.resolveID(get("def_tech"), defTech)
		offID := strings.TrimSpace(get("off_tech_id"))
		offTech := get("off_tech_label")
		offResolved := c.resolveID(get("off_tech"), offTech)
		if offID == "" {
			offID = offResolved
		}
		m := MappingRow{
			QueryTechnique: get("query_def_tech_label"), TopTechnique: get("top_def_tech_label"),
			Tactic: get("def_tactic_label"), DefensiveTechnique: defTech,
			DefensiveArtifact: get("def_artifact_label"), OffensiveArtifact: get("off_artifact_label"),
			OffensiveTechnique: offTech, AttackID: offID,
			Framework: localID(get("framework_root_iri")), OffensiveTactic: get("off_tactic_label"),
			DefensiveTechniqueID: defID, OffensiveTechniqueID: offResolved,
		}
		if m.AttackID == "" || m.DefensiveTechnique == "" {
			continue
		}
		pos := len(c.Mappings)
		c.Mappings = append(c.Mappings, m)
		c.mappingByAttack[strings.ToLower(m.AttackID)] = append(c.mappingByAttack[strings.ToLower(m.AttackID)], pos)
		if defID != "" {
			c.mappingByDef[strings.ToLower(defID)] = append(c.mappingByDef[strings.ToLower(defID)], pos)
		}
		c.mappingByOff[strings.ToLower(m.OffensiveTechnique)] = append(c.mappingByOff[strings.ToLower(m.OffensiveTechnique)], pos)
		if defID != "" && offResolved != "" {
			key := strings.ToLower(offResolved + "|countermeasured-by|" + defID)
			if !seenRelations[key] {
				seenRelations[key] = true
				c.Relationships = append(c.Relationships, Relation{
					Source: offResolved, Predicate: "countermeasured-by", Target: defID,
					SourceName: m.OffensiveTechnique, TargetName: m.DefensiveTechnique, Origin: "inferred",
				})
			}
		}
	}
}

func (c *Catalog) resolveID(iri, label string) string {
	if id := localID(iri); id != "" {
		if o, ok := c.Get(id); ok {
			return o.ID
		}
	}
	if o, ok := c.Get(label); ok {
		return o.ID
	}
	return ""
}

func (c *Catalog) index() {
	for i := range c.Relationships {
		rel := &c.Relationships[i]
		c.relBySource[strings.ToLower(rel.Source)] = append(c.relBySource[strings.ToLower(rel.Source)], i)
		c.relByTarget[strings.ToLower(rel.Target)] = append(c.relByTarget[strings.ToLower(rel.Target)], i)
	}
	counts := map[string]int{}
	for _, o := range c.Objects {
		counts[string(o.Kind)]++
	}
	c.Stats["version"] = c.Version
	c.Stats["source_url"] = c.SourceURL
	c.Stats["objects"] = len(c.Objects)
	c.Stats["relationships"] = len(c.Relationships)
	c.Stats["mappings"] = len(c.Mappings)
	c.Stats["by_kind"] = counts
}

func (c *Catalog) Get(id string) (Object, bool) {
	if c == nil {
		return Object{}, false
	}
	key := strings.ToLower(strings.TrimSpace(id))
	if key == "" {
		return Object{}, false
	}
	if idx, ok := c.byID[key]; ok {
		return c.Objects[idx], true
	}
	if idx, ok := c.byAlias[key]; ok {
		return c.Objects[idx], true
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
	Tactic     string
	ExternalID string
	Limit      int
}

func (c *Catalog) Search(q SearchQuery) []Object {
	if c == nil {
		return []Object{}
	}
	needle := NameKey(q.Text)
	out := make([]Object, 0)
	for _, o := range c.Objects {
		if q.Kind != "" && o.Kind != q.Kind {
			continue
		}
		if q.Tactic != "" && !strings.EqualFold(o.Tactic, q.Tactic) {
			continue
		}
		if q.ExternalID != "" && !strings.EqualFold(o.ExternalID, q.ExternalID) {
			continue
		}
		if needle != "" && !strings.Contains(NameKey(o.ID+" "+o.Name+" "+o.Description+" "+o.Tactic), needle) {
			continue
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 25
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (c *Catalog) ByKind(kind Kind, limit int) []Object {
	return c.Search(SearchQuery{Kind: kind, Limit: limit})
}

func (c *Catalog) Related(id, predicate string) []Relation {
	if c == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(id))
	indexes := append([]int{}, c.relBySource[key]...)
	indexes = append(indexes, c.relByTarget[key]...)
	seen := map[int]bool{}
	out := make([]Relation, 0)
	for _, idx := range indexes {
		if seen[idx] {
			continue
		}
		seen[idx] = true
		rel := c.Relationships[idx]
		if predicate != "" && !strings.EqualFold(rel.Predicate, predicate) {
			continue
		}
		out = append(out, rel)
	}
	return out
}

func (c *Catalog) Descendants(id string) []Object {
	if c == nil {
		return []Object{}
	}
	root, ok := c.Get(id)
	if !ok {
		return []Object{}
	}
	seen := map[string]bool{}
	out := make([]Object, 0)
	queue := []string{root.ID}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, rel := range c.Related(current, "subclass-of") {
			next := rel.Source
			if strings.EqualFold(next, current) {
				continue
			}
			if o, ok := c.Get(next); ok && !seen[o.ID] {
				seen[o.ID] = true
				out = append(out, o)
				queue = append(queue, o.ID)
			}
		}
		for _, o := range c.Objects {
			for _, parent := range o.Parents {
				if strings.EqualFold(parent, current) && !seen[o.ID] {
					seen[o.ID] = true
					out = append(out, o)
					queue = append(queue, o.ID)
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (c *Catalog) Tactics() []Object {
	return c.ByKind(KindTactic, 200)
}

type Countermeasure struct {
	Object       Object   `json:"object"`
	Confidence   float64  `json:"confidence"`
	Evidence     string   `json:"evidence"`
	AttackID     string   `json:"attack_id,omitempty"`
	Tactic       string   `json:"tactic,omitempty"`
	TopTechnique string   `json:"top_technique,omitempty"`
	Artifacts    []string `json:"artifacts,omitempty"`
	Rows         int      `json:"rows"`
}

func (c *Catalog) CountermeasuresForAttack(id string, limit int) []Countermeasure {
	if c == nil {
		return []Countermeasure{}
	}
	key := strings.ToLower(strings.TrimSpace(id))
	indexes := append([]int{}, c.mappingByAttack[key]...)
	if len(indexes) == 0 {
		if o, ok := c.Get(id); ok {
			indexes = append(indexes, c.mappingByOff[NameKey(o.Name)]...)
		}
	}
	byObject := map[string]*Countermeasure{}
	for _, idx := range indexes {
		row := c.Mappings[idx]
		defID := c.resolveIDFromMapping(row.DefensiveTechniqueID, row.DefensiveTechnique)
		o, ok := c.Get(defID)
		if !ok {
			continue
		}
		entry := byObject[o.ID]
		if entry == nil {
			entry = &Countermeasure{
				Object: o, Confidence: 0.6, AttackID: row.AttackID, Tactic: row.Tactic,
				TopTechnique: row.TopTechnique, Artifacts: []string{},
			}
			byObject[o.ID] = entry
		}
		entry.Rows++
		entry.Confidence = 0.95
		entry.Evidence = fmt.Sprintf("D3FEND inferred mapping: %s -> %s via %s", row.OffensiveTechnique, row.DefensiveTechnique, row.DefensiveArtifact)
		for _, artifact := range []string{row.DefensiveArtifact, row.OffensiveArtifact} {
			if artifact != "" {
				entry.Artifacts = uniqueSorted(append(entry.Artifacts, artifact))
			}
		}
	}
	out := make([]Countermeasure, 0, len(byObject))
	for _, item := range byObject {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		if out[i].Rows != out[j].Rows {
			return out[i].Rows > out[j].Rows
		}
		return out[i].Object.ID < out[j].Object.ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (c *Catalog) resolveIDFromMapping(id, label string) string {
	if id != "" {
		if o, ok := c.Get(id); ok {
			return o.ID
		}
	}
	if o, ok := c.Get(label); ok {
		return o.ID
	}
	return ""
}

func localID(value string) string {
	v := strings.TrimSpace(value)
	if i := strings.LastIndexAny(v, "#/:"); i >= 0 {
		v = v[i+1:]
	}
	if decoded, err := url.PathUnescape(v); err == nil {
		v = decoded
	}
	return strings.TrimSpace(v)
}

func firstRef(value any) string {
	refs := refValues(value)
	if len(refs) == 0 {
		return ""
	}
	return refs[0]
}

func refValues(value any) []string {
	out := make([]string, 0)
	switch v := value.(type) {
	case string:
		if v != "" {
			out = append(out, v)
		}
	case map[string]any:
		if id := stringValue(v["@id"]); id != "" {
			out = append(out, id)
		}
	case []any:
		for _, item := range v {
			out = append(out, refValues(item)...)
		}
	}
	return out
}

func stringList(value any) []string {
	out := make([]string, 0)
	switch v := value.(type) {
	case string:
		if v != "" {
			out = append(out, v)
		}
	case map[string]any:
		if s := stringValue(v["@value"]); s != "" {
			out = append(out, s)
		}
	case []any:
		for _, item := range v {
			out = append(out, stringList(item)...)
		}
	}
	return uniqueSorted(out)
}

func stringValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprintf("%v", v)
	case map[string]any:
		if s, ok := v["@value"].(string); ok {
			return s
		}
	case []any:
		if len(v) > 0 {
			return stringValue(v[0])
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
