package emb3d

import (
	"fmt"
	"sort"
	"strings"
)

type AssetInput struct {
	Type         string           `json:"type,omitempty"`
	Domain       string           `json:"domain,omitempty"`
	IP           string           `json:"ip,omitempty"`
	URL          string           `json:"url,omitempty"`
	ServiceType  string           `json:"service_type,omitempty"`
	ServiceName  string           `json:"service_name,omitempty"`
	Technologies []string         `json:"technologies,omitempty"`
	OpenPorts    []map[string]any `json:"open_ports,omitempty"`
	Auth         []map[string]any `json:"auth,omitempty"`
	Extra        map[string]any   `json:"extra,omitempty"`
}

type PropertyInference struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Confidence float64 `json:"confidence"`
	Evidence   string  `json:"evidence"`
}

type Profile struct {
	ID         int64    `json:"id"`
	TaskID     int64    `json:"task_id"`
	AssetID    int64    `json:"asset_id"`
	Name       string   `json:"name"`
	Properties []string `json:"properties"`
	CreatedAt  string   `json:"created_at,omitempty"`
}

type ThreatAssessment struct {
	Threat      Object   `json:"threat"`
	Properties  []Object `json:"properties"`
	Mitigations []Object `json:"mitigations"`
}

type Report struct {
	Profile     *Profile           `json:"profile,omitempty"`
	Properties  []Object           `json:"properties"`
	Threats     []ThreatAssessment `json:"threats"`
	Mitigations []Object           `json:"mitigations"`
	Summary     map[string]any     `json:"summary"`
}

func NormalizeProfile(p *Profile) error {
	if p == nil {
		return fmt.Errorf("profile is nil")
	}
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = "Device property profile"
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(p.Properties))
	for _, id := range p.Properties {
		norm := NormalizeID(id)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	if len(out) == 0 {
		return fmt.Errorf("at least one EMB3D property is required")
	}
	p.Properties = out
	return nil
}

func (c *Catalog) Assess(ids []string, profile *Profile) Report {
	report := Report{Summary: map[string]any{}, Properties: []Object{}, Threats: []ThreatAssessment{}, Mitigations: []Object{}}
	if c == nil {
		return report
	}
	seenProps := map[string]bool{}
	for _, id := range c.PropertyClosure(ids) {
		if o, ok := c.MustKind(id, KindProperty); ok && !seenProps[o.ExternalID] {
			seenProps[o.ExternalID] = true
			report.Properties = append(report.Properties, o)
		}
	}
	sortObjects(report.Properties)
	seenMitigations := map[string]bool{}
	byCategory := map[string]int{}
	byMaturity := map[string]int{}
	unmitigated := 0
	for _, threat := range c.ThreatsForProperties(ids) {
		props := c.PropertiesForThreat(threat.ExternalID)
		mits := c.MitigationsForThreat(threat.ExternalID)
		report.Threats = append(report.Threats, ThreatAssessment{Threat: threat, Properties: props, Mitigations: mits})
		byCategory[threat.Category]++
		byMaturity[threat.Maturity]++
		if len(mits) == 0 {
			unmitigated++
		}
		for _, m := range mits {
			if seenMitigations[m.ExternalID] {
				continue
			}
			seenMitigations[m.ExternalID] = true
			report.Mitigations = append(report.Mitigations, m)
		}
	}
	sort.Slice(report.Mitigations, func(i, j int) bool { return report.Mitigations[i].ExternalID < report.Mitigations[j].ExternalID })
	if profile != nil {
		report.Profile = profile
	}
	report.Summary["properties"] = len(report.Properties)
	report.Summary["threats"] = len(report.Threats)
	report.Summary["mitigations"] = len(report.Mitigations)
	report.Summary["unmitigated_threats"] = unmitigated
	report.Summary["by_category"] = byCategory
	report.Summary["by_maturity"] = byMaturity
	return report
}

type Capability struct {
	ThreatID    string   `json:"threat_id"`
	Name        string   `json:"name"`
	Category    string   `json:"category,omitempty"`
	Maturity    string   `json:"maturity,omitempty"`
	Properties  []string `json:"properties,omitempty"`
	Mitigations []string `json:"mitigations,omitempty"`
	Mode        string   `json:"mode"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Guardrails  []string `json:"guardrails"`
}

func (c *Catalog) Capabilities(category string, maturity string) []Capability {
	out := make([]Capability, 0)
	if c == nil {
		return out
	}
	for _, threat := range c.ByKind(KindThreat) {
		if category != "" && !strings.EqualFold(threat.Category, category) {
			continue
		}
		if maturity != "" && !strings.EqualFold(threat.Maturity, maturity) {
			continue
		}
		props := c.PropertiesForThreat(threat.ExternalID)
		mits := c.MitigationsForThreat(threat.ExternalID)
		propIDs := make([]string, 0, len(props))
		for _, p := range props {
			propIDs = append(propIDs, p.ExternalID)
		}
		mitIDs := make([]string, 0, len(mits))
		for _, m := range mits {
			mitIDs = append(mitIDs, m.ExternalID)
		}
		out = append(out, Capability{
			ThreatID: threat.ExternalID, Name: threat.Name, Category: threat.Category,
			Maturity: threat.Maturity, Properties: propIDs, Mitigations: mitIDs,
			Mode: "evidence-mapping", Status: "catalogued/manual",
			Description: "ARTEX maps device properties and captured evidence to this EMB3D threat; no turnkey offensive module is enabled by default.",
			Guardrails:  []string{"authorized-scope-only", "intercept-approval-required", "evidence-or-confirmation-required"},
		})
	}
	return out
}

func (c *Catalog) InferProperties(asset AssetInput) []PropertyInference {
	byID := map[string]PropertyInference{}
	add := func(id string, confidence float64, evidence string) {
		o, ok := c.MustKind(id, KindProperty)
		if !ok {
			return
		}
		norm := o.ExternalID
		existing, ok := byID[norm]
		if ok && existing.Confidence >= confidence {
			return
		}
		byID[norm] = PropertyInference{ID: norm, Name: o.Name, Confidence: confidence, Evidence: evidence}
	}
	for key, value := range asset.Extra {
		keyLower := strings.ToLower(strings.TrimSpace(key))
		if keyLower == "emb3d_properties" || keyLower == "emb3d_property_ids" || keyLower == "properties" {
			for _, id := range stringValues(value) {
				add(id, 0.95, fmt.Sprintf("explicit %s metadata", key))
			}
		}
		truthy := isTruthy(value)
		switch keyLower {
		case "bootloader":
			if truthy {
				add("PID-21", 0.9, "asset metadata: bootloader")
			}
		case "debug", "debugging", "jtag", "uart":
			if truthy {
				add("PID-15", 0.9, "asset metadata: "+keyLower)
				add("PID-22", 0.85, "asset metadata: "+keyLower)
			}
		case "os", "kernel", "rtos":
			if truthy {
				add("PID-23", 0.9, "asset metadata: "+keyLower)
				add("PID-231", 0.7, "asset metadata: "+keyLower)
			}
		case "driver", "drivers", "modules":
			if truthy {
				add("PID-231", 0.85, "asset metadata: "+keyLower)
			}
		case "container", "docker", "kubernetes":
			if truthy {
				add("PID-24", 0.9, "asset metadata: "+keyLower)
				add("PID-241", 0.85, "asset metadata: "+keyLower)
			}
		case "hypervisor", "vm":
			if truthy {
				add("PID-24", 0.9, "asset metadata: "+keyLower)
				add("PID-242", 0.85, "asset metadata: "+keyLower)
			}
		case "root_of_trust", "secure_boot", "trustzone":
			if truthy {
				add("PID-25", 0.9, "asset metadata: "+keyLower)
			}
		case "firmware_update", "updates", "ota":
			if truthy {
				add("PID-27", 0.9, "asset metadata: "+keyLower)
			}
		case "logs", "logging":
			if truthy {
				add("PID-28", 0.8, "asset metadata: "+keyLower)
				add("PID-34", 0.8, "asset metadata: "+keyLower)
			}
		case "custom_programs", "program_upload", "ide":
			if truthy {
				add("PID-32", 0.85, "asset metadata: "+keyLower)
			}
		case "routing", "router", "switch":
			if truthy {
				add("PID-42", 0.9, "asset metadata: "+keyLower)
			}
		case "external_memory", "spi", "i2c":
			if truthy {
				add("PID-12", 0.85, "asset metadata: "+keyLower)
				add("PID-121", 0.8, "asset metadata: "+keyLower)
			}
		case "memory_protection", "mmu", "mpu":
			if truthy {
				add("PID-23222", 0.85, "asset metadata: "+keyLower)
			}
		}
	}
	tech := strings.ToLower(strings.Join(asset.Technologies, " "))
	service := strings.ToLower(strings.TrimSpace(asset.ServiceName + " " + asset.ServiceType + " " + asset.URL))
	assetType := strings.ToLower(strings.TrimSpace(asset.Type))
	if strings.Contains(tech, "java") || strings.Contains(tech, "python") || strings.Contains(tech, "php") || strings.Contains(tech, "dotnet") || strings.Contains(tech, "node") {
		add("PID-312", 0.85, "technology fingerprint: "+tech)
		add("PID-3121", 0.8, "technology fingerprint: "+tech)
	}
	if strings.Contains(tech, "c++") || strings.Contains(tech, "c/c++") || strings.Contains(tech, "cc") {
		add("PID-312", 0.8, "technology fingerprint: "+tech)
		add("PID-3122", 0.75, "technology fingerprint: "+tech)
	}
	if strings.Contains(tech, "linux") || strings.Contains(tech, "windows") || strings.Contains(tech, "vxworks") || strings.Contains(tech, "qnx") || strings.Contains(tech, "rtos") {
		add("PID-23", 0.8, "technology fingerprint: "+tech)
	}
	if strings.Contains(tech, "docker") || strings.Contains(tech, "kubernetes") {
		add("PID-24", 0.8, "technology fingerprint: "+tech)
		add("PID-241", 0.8, "technology fingerprint: "+tech)
	}
	if strings.Contains(tech, "router") || strings.Contains(tech, "routing") || strings.Contains(tech, "switch") {
		add("PID-42", 0.8, "technology fingerprint: "+tech)
	}
	if strings.Contains(service, "http") || strings.HasPrefix(strings.ToLower(asset.URL), "http") {
		add("PID-311", 0.85, "HTTP service evidence")
		add("PID-33", 0.8, "interactive service evidence")
	}
	if assetType == "app" || assetType == "service" || assetType == "endpoint" || asset.ServiceName != "" || asset.ServiceType != "" {
		add("PID-31", 0.8, "application/service asset evidence")
		add("PID-33", 0.7, "interactive service evidence")
	}
	if len(asset.OpenPorts) > 0 || asset.URL != "" {
		add("PID-41", 0.85, "remote network service evidence")
		add("PID-411", 0.75, "remote service evidence")
		if len(asset.Auth) > 0 {
			add("PID-332", 0.8, "authentication evidence")
		} else {
			add("PID-331", 0.6, "no authentication evidence")
		}
	}
	out := make([]PropertyInference, 0, len(byID))
	for _, item := range byID {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func stringValues(value any) []string {
	switch v := value.(type) {
	case string:
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func isTruthy(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "yes" || s == "1"
	case float64:
		return v > 0
	case int:
		return v > 0
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return false
	}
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
	m.ObjectID = NormalizeID(m.ObjectID)
	if m.ObjectID == "" {
		return fmt.Errorf("object_id is required")
	}
	m.ObjectKind = Kind(strings.ToLower(strings.TrimSpace(string(m.ObjectKind))))
	if m.ObjectKind == "" {
		switch {
		case strings.HasPrefix(m.ObjectID, "PID-"):
			m.ObjectKind = KindProperty
		case strings.HasPrefix(m.ObjectID, "TID-"):
			m.ObjectKind = KindThreat
		case strings.HasPrefix(m.ObjectID, "MID-"):
			m.ObjectKind = KindMitigation
		}
	}
	switch m.ObjectKind {
	case KindProperty, KindThreat, KindMitigation:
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
		m.ObjectID = o.ExternalID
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
			row = &CoverageRow{ObjectKind: m.ObjectKind, ObjectID: m.ObjectID, ObjectName: m.ObjectName, Sources: []string{}}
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

func uniqueSorted(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
