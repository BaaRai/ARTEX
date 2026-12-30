package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// cveRecord is the part of a CVE JSON 5 record that a summary is built from.
type cveRecord struct {
	Metadata struct {
		State     string `json:"state"`
		Published string `json:"datePublished"`
		Updated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveContainer   `json:"cna"`
		ADP []cveContainer `json:"adp"`
	} `json:"containers"`
}

type cveContainer struct {
	Provider struct {
		ShortName string `json:"shortName"`
	} `json:"providerMetadata"`
	Title        string `json:"title"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics      []map[string]json.RawMessage `json:"metrics"`
	ProblemTypes []struct {
		Descriptions []struct {
			CWEID       string `json:"cweId"`
			Description string `json:"description"`
		} `json:"descriptions"`
	} `json:"problemTypes"`
	Affected []struct {
		Vendor        string       `json:"vendor"`
		Product       string       `json:"product"`
		PackageName   string       `json:"packageName"`
		DefaultStatus string       `json:"defaultStatus"`
		Versions      []cveVersion `json:"versions"`
	} `json:"affected"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
}

type cveVersion struct {
	Version         string             `json:"version,omitempty"`
	LessThan        string             `json:"lessThan,omitempty"`
	LessThanOrEqual string             `json:"lessThanOrEqual,omitempty"`
	Status          string             `json:"status,omitempty"`
	Changes         []cveVersionChange `json:"changes,omitempty"`
}

type cveVersionChange struct {
	At     string `json:"at"`
	Status string `json:"status"`
}

type cveSummaryScore struct {
	Source   string   `json:"source,omitempty"`
	Version  string   `json:"version,omitempty"`
	Score    *float64 `json:"score,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Vector   string   `json:"vector,omitempty"`
}

type cveSummaryProduct struct {
	Source        string       `json:"source,omitempty"`
	Vendor        string       `json:"vendor,omitempty"`
	Product       string       `json:"product,omitempty"`
	DefaultStatus string       `json:"default_status,omitempty"`
	Versions      []cveVersion `json:"versions,omitempty"`
}

type cveSummary struct {
	Title       string              `json:"title,omitempty"`
	State       string              `json:"state,omitempty"`
	Published   string              `json:"published,omitempty"`
	Updated     string              `json:"updated,omitempty"`
	Description string              `json:"description,omitempty"`
	CVSS        []cveSummaryScore   `json:"cvss,omitempty"`
	CWEs        []string            `json:"cwes,omitempty"`
	Affected    []cveSummaryProduct `json:"affected,omitempty"`
	References  []string            `json:"references,omitempty"`
}

// cveSummaryLimits bounds one summary: bytes per text, entries per list.
type cveSummaryLimits struct {
	description, text, url                 int
	scores, cwes, products, versions, refs int
}

// cveSummaryTiers are tried in order until the rendered result fits.
var cveSummaryTiers = []cveSummaryLimits{
	{description: 4000, text: 200, url: 500, scores: 6, cwes: 10, products: 12, versions: 6, refs: 10},
	{description: 1500, text: 100, url: 300, scores: 4, cwes: 5, products: 5, versions: 3, refs: 5},
	{description: 500, text: 60, url: 200, scores: 2, cwes: 3, products: 2, versions: 2, refs: 2},
}

var cveMetricKeys = []string{"cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"}

// cveSummaryBuilder records what the limits removed, so the agent can tell a
// field the source lacks from one that was cut.
type cveSummaryBuilder struct {
	limits  cveSummaryLimits
	omitted map[string]int
	clipped map[string]bool
}

func (b *cveSummaryBuilder) clip(field, s string, limit int) string {
	s = strings.TrimSpace(s)
	if len(s) <= limit {
		return s
	}
	b.clipped[field] = true
	return capText(s, limit)
}

func (b *cveSummaryBuilder) text(field, s string) string { return b.clip(field, s, b.limits.text) }

// room reports whether a list may take one more entry and counts it when not.
func (b *cveSummaryBuilder) room(field string, have, limit int) bool {
	if have < limit {
		return true
	}
	b.omitted[field]++
	return false
}

// summarizeCVERecord extracts the bounded fields of a validated record. ok is
// false when the record cannot be read as JSON.
func summarizeCVERecord(record string, limits cveSummaryLimits) (s cveSummary, b *cveSummaryBuilder, ok bool) {
	b = &cveSummaryBuilder{limits: limits, omitted: map[string]int{}, clipped: map[string]bool{}}
	var r cveRecord
	// Unmarshal skips a field of an unexpected type and still fills the others.
	var typeErr *json.UnmarshalTypeError
	if err := json.Unmarshal([]byte(record), &r); err != nil && !errors.As(err, &typeErr) {
		return s, b, false
	}
	containers := append([]cveContainer{r.Containers.CNA}, r.Containers.ADP...)
	s.Title = b.text("title", r.Containers.CNA.Title)
	s.State = b.text("state", r.Metadata.State)
	s.Published = b.text("published", r.Metadata.Published)
	s.Updated = b.text("updated", r.Metadata.Updated)
	s.Description = b.clip("description", cveDescription(containers), limits.description)
	for _, c := range containers {
		source := b.text("source", c.Provider.ShortName)
		b.addScores(&s, source, c)
		b.addCWEs(&s, c)
		b.addAffected(&s, source, c)
	}
	b.addReferences(&s, containers)
	return s, b, true
}

// cveDescription prefers the first English text, the CNA's before any other.
func cveDescription(containers []cveContainer) string {
	fallback := ""
	for _, c := range containers {
		for _, d := range c.Descriptions {
			if strings.TrimSpace(d.Value) == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(d.Lang), "en") {
				return d.Value
			}
			fallback = cmp.Or(fallback, d.Value)
		}
	}
	return fallback
}

func (b *cveSummaryBuilder) addScores(s *cveSummary, source string, c cveContainer) {
	for _, metric := range c.Metrics {
		for _, key := range cveMetricKeys {
			raw, found := metric[key]
			if !found {
				continue
			}
			var m struct {
				Version  string   `json:"version"`
				Score    *float64 `json:"baseScore"`
				Severity string   `json:"baseSeverity"`
				Vector   string   `json:"vectorString"`
			}
			_ = json.Unmarshal(raw, &m)
			if m.Score == nil && m.Vector == "" {
				continue
			}
			if !b.room("cvss", len(s.CVSS), b.limits.scores) {
				continue
			}
			// A cut vector is a wrong vector: drop it whole.
			if len(m.Vector) > b.limits.url {
				b.omitted["cvss_vector"]++
				m.Vector = ""
			}
			s.CVSS = append(s.CVSS, cveSummaryScore{
				Source: source, Version: b.text("cvss", m.Version), Score: m.Score,
				Severity: b.text("cvss", m.Severity), Vector: m.Vector,
			})
		}
	}
}

func (b *cveSummaryBuilder) addCWEs(s *cveSummary, c cveContainer) {
	for _, p := range c.ProblemTypes {
		for _, d := range p.Descriptions {
			cwe := b.text("cwes", cmp.Or(d.CWEID, d.Description))
			if cwe == "" || strings.EqualFold(cwe, "n/a") || slices.Contains(s.CWEs, cwe) {
				continue
			}
			if b.room("cwes", len(s.CWEs), b.limits.cwes) {
				s.CWEs = append(s.CWEs, cwe)
			}
		}
	}
}

func (b *cveSummaryBuilder) addAffected(s *cveSummary, source string, c cveContainer) {
	for _, a := range c.Affected {
		if !b.room("affected", len(s.Affected), b.limits.products) {
			continue
		}
		p := cveSummaryProduct{
			Source: source, Vendor: b.text("affected", a.Vendor),
			Product:       b.text("affected", cmp.Or(a.Product, a.PackageName)),
			DefaultStatus: b.text("affected", a.DefaultStatus),
		}
		for _, v := range a.Versions {
			if !b.room("affected_versions", len(p.Versions), b.limits.versions) {
				continue
			}
			out := cveVersion{
				Version: b.text("affected_versions", v.Version), LessThan: b.text("affected_versions", v.LessThan),
				LessThanOrEqual: b.text("affected_versions", v.LessThanOrEqual), Status: b.text("affected_versions", v.Status),
			}
			// Changes flip the status inside a range, for example a fixed backport.
			for _, ch := range v.Changes {
				if b.room("affected_version_changes", len(out.Changes), b.limits.versions) {
					out.Changes = append(out.Changes, cveVersionChange{
						At: b.text("affected_versions", ch.At), Status: b.text("affected_versions", ch.Status),
					})
				}
			}
			p.Versions = append(p.Versions, out)
		}
		s.Affected = append(s.Affected, p)
	}
}

// addReferences keeps advisories, patches and exploits before untagged links.
func (b *cveSummaryBuilder) addReferences(s *cveSummary, containers []cveContainer) {
	var first, rest []string
	seen := map[string]bool{}
	tagged := map[string]bool{}
	for _, c := range containers {
		for _, ref := range c.References {
			for _, tag := range ref.Tags {
				switch strings.ToLower(tag) {
				case "vendor-advisory", "patch", "mitigation", "exploit":
					tagged[ref.URL] = true
				}
			}
		}
	}
	for _, c := range containers {
		for _, ref := range c.References {
			if ref.URL == "" || seen[ref.URL] {
				continue
			}
			seen[ref.URL] = true
			if tagged[ref.URL] {
				first = append(first, ref.URL)
			} else {
				rest = append(rest, ref.URL)
			}
		}
	}
	for _, u := range append(first, rest...) {
		// A cut URL points elsewhere: drop it whole.
		if len(u) > b.limits.url {
			b.omitted["references"]++
		} else if b.room("references", len(s.References), b.limits.refs) {
			s.References = append(s.References, u)
		}
	}
}

// missingFields names the summary fields the source record does not carry. A
// field that was only cut for size is not missing.
func (b *cveSummaryBuilder) missingFields(s cveSummary) []string {
	var missing []string
	for _, f := range []struct {
		name  string
		empty bool
	}{
		{"title", s.Title == ""}, {"published", s.Published == ""}, {"updated", s.Updated == ""},
		{"description", s.Description == ""}, {"cvss", len(s.CVSS) == 0}, {"cwes", len(s.CWEs) == 0},
		{"affected", len(s.Affected) == 0}, {"references", len(s.References) == 0},
	} {
		if f.empty && b.omitted[f.name] == 0 {
			missing = append(missing, f.name)
		}
	}
	return missing
}

// renderCVESummary returns the largest summary whose JSON and rendered forms
// both fit, or "" when none does. envelope fields are kept in every tier.
func renderCVESummary(record string, envelope map[string]any, render func(string) string) string {
	for _, limits := range cveSummaryTiers {
		s, b, ok := summarizeCVERecord(record, limits)
		if !ok {
			return ""
		}
		out := map[string]any{"record_summarized": true, "summary": s}
		for k, v := range envelope {
			out[k] = v
		}
		if missing := b.missingFields(s); len(missing) > 0 {
			out["missing_in_source"] = missing
		}
		if len(b.omitted) > 0 {
			out["omitted_for_size"] = b.omitted
		}
		if len(b.clipped) > 0 {
			fields := make([]string, 0, len(b.clipped))
			for f := range b.clipped {
				fields = append(fields, f)
			}
			slices.Sort(fields)
			out["truncated_fields"] = fields
		}
		body, err := json.Marshal(out)
		if err != nil {
			return ""
		}
		if len(body) > cveLookupMaxToolRecordBytes {
			continue
		}
		if rendered := render(string(body)); len(rendered) <= cveLookupMaxRenderedBytes {
			return rendered
		}
	}
	return ""
}
