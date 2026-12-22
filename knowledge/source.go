package knowledge

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type SourceSpec struct {
	Name     string
	Kind     string
	URL      string
	License  string
	Schedule string
	Enabled  bool
	MaxBytes int64
}

type Cursor struct {
	Token        string
	UpdatedAfter time.Time
}

type RecordSink interface {
	Document(context.Context, string, Document, DerivedDocument) error
	Enrichment(context.Context, string, EntityEnrichment) error
}

// ArtifactSink stores inert provenance for an executable artifact without
// handing it to a runner. Importers use it for template/PoC filenames and hashes.
type ArtifactSink interface {
	Artifact(context.Context, string, string, string, string, string, json.RawMessage) error
}

type Fetcher interface {
	Fetch(context.Context, SourceSpec, Cursor, RecordSink) (Cursor, bool, error)
}

// DefaultDynamicSources contains compact feeds ARTEX can refresh without a multi-gigabyte initial import.
func DefaultDynamicSources() []SourceSpec {
	return []SourceSpec{
		{Name: "kev", Kind: "kev-json", URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", Schedule: "0 2 * * *", Enabled: true},
		{Name: "epss", Kind: "epss-csv", URL: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", Schedule: "0 4 * * *", Enabled: true},
	}
}

// CatalogSources mirrors the large curated corpus used by THE FRAMEWORK. Large
// archives and repositories are operator-staged and imported with artex-ingest;
// they are deliberately not downloaded by ARTEX's live agent server.
func CatalogSources() []SourceSpec {
	return []SourceSpec{
		{Name: "osv", Kind: "osv-json", URL: "https://storage.googleapis.com/osv-vulnerabilities/all.zip", Enabled: false, MaxBytes: 6 << 30},
		{Name: "cwe", Kind: "cwe-xml", URL: "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip", Enabled: false, MaxBytes: 128 << 20},
		{Name: "cvelist", Kind: "cve-json5", URL: "https://github.com/CVEProject/cvelistV5/archive/refs/heads/main.tar.gz", Enabled: false, MaxBytes: 4 << 30},
		{Name: "nuclei-templates", Kind: "yaml-tree", URL: "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz", Enabled: false, MaxBytes: 2 << 30},
		{Name: "exploitdb", Kind: "exploitdb-csv", URL: "https://gitlab.com/exploit-database/exploitdb/-/archive/main/exploitdb-main.tar.gz", Enabled: false, MaxBytes: 2 << 30},
		{Name: "phrack", Kind: "text-tree", URL: "https://archives.phrack.org/tgz/", Enabled: false, MaxBytes: 2 << 30},
		{Name: "owasp-cheatsheets", Kind: "markdown-tree", URL: "https://github.com/OWASP/CheatSheetSeries/archive/refs/heads/master.tar.gz", License: "CC-BY-SA-4.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "owasp-wstg", Kind: "markdown-tree", URL: "https://github.com/OWASP/wstg/archive/refs/heads/master.tar.gz", License: "CC-BY-SA-4.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "owasp-asvs", Kind: "markdown-tree", URL: "https://github.com/OWASP/ASVS/archive/refs/heads/master.tar.gz", License: "CC-BY-SA-4.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "owasp-top10", Kind: "markdown-tree", URL: "https://github.com/OWASP/Top10/archive/refs/heads/master.tar.gz", License: "CC-BY-SA-4.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "owasp-mastg", Kind: "markdown-tree", URL: "https://github.com/OWASP/mastg/archive/refs/heads/master.tar.gz", License: "CC-BY-SA-4.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "cisa-advisories", Kind: "cisa-rss", URL: "https://www.cisa.gov/cybersecurity-advisories/all.xml", Enabled: false, MaxBytes: 8 << 20},
		{Name: "intel-sdm", Kind: "pdf-text", URL: "https://cdrdv2.intel.com/v1/dl/getContent/671200", Enabled: false, MaxBytes: 64 << 20},
		{Name: "sslbl", Kind: "ioc-csv", URL: "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", License: "CC0-1.0", Enabled: false, MaxBytes: 512 << 20},
		{Name: "feodo-c2", Kind: "ioc-csv", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.csv", License: "CC0-1.0", Enabled: false, MaxBytes: 64 << 20},
		{Name: "eset-malware-ioc", Kind: "misp-tree", URL: "https://github.com/eset/malware-ioc/archive/refs/heads/master.tar.gz", License: "BSD-2-Clause", Enabled: false, MaxBytes: 2 << 30},
	}
}

// EmbeddedSourceSpecs registers the taxonomy pack as searchable knowledge without a network sync.
func EmbeddedSourceSpecs(pack *Pack) []SourceSpec {
	if pack == nil {
		return nil
	}
	var out []SourceSpec
	for _, name := range pack.SourceNames() {
		info, ok := pack.SourceInfo(name)
		if !ok {
			continue
		}
		out = append(out, SourceSpec{Name: name, Kind: "embedded", URL: info.SourceURL, License: info.License, Enabled: true})
	}
	return out
}

// EmitEmbedded writes each compact ATT&CK/WSTG/CWE entry through a streaming sink.
func EmitEmbedded(ctx context.Context, pack *Pack, sink RecordSink) error {
	if pack == nil || sink == nil {
		return fmt.Errorf("knowledge pack and sink are required")
	}
	for _, name := range pack.SourceNames() {
		s := pack.sources[name]
		for _, entry := range s.entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			raw, err := json.Marshal(entry)
			if err != nil {
				return err
			}
			content := entry.ID + " " + entry.Name
			if len(entry.Category) != 0 {
				content += "\nCategory: " + strings.Join(entry.Category, ", ")
			}
			if entry.Description != "" {
				content += "\n" + entry.Description
			}
			derived := DerivedDocument{Title: entry.ID + ": " + entry.Name, Content: content,
				Chunks: splitChunks(content), Entities: []Entity{{Kind: name, Key: entry.ID, Label: entry.Name}}}
			doc := Document{ExternalID: entry.ID, Title: derived.Title, URL: entry.URL, ContentType: "application/json", Raw: raw}
			if err := sink.Document(ctx, name, doc, derived); err != nil {
				return err
			}
		}
	}
	return nil
}

// EmitEmbeddedSource streams just one embedded taxonomy for atomic source promotion.
func EmitEmbeddedSource(ctx context.Context, pack *Pack, source string, sink RecordSink) error {
	if pack == nil || sink == nil {
		return fmt.Errorf("knowledge pack and sink are required")
	}
	s, ok := pack.sources[source]
	if !ok {
		return fmt.Errorf("embedded source %q not found", source)
	}
	for _, entry := range s.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		content := entry.ID + " " + entry.Name
		if len(entry.Category) != 0 {
			content += "\nCategory: " + strings.Join(entry.Category, ", ")
		}
		if entry.Description != "" {
			content += "\n" + entry.Description
		}
		derived := DerivedDocument{Title: entry.ID + ": " + entry.Name, Content: content, Chunks: splitChunks(content), Entities: []Entity{{Kind: source, Key: entry.ID, Label: entry.Name}}}
		doc := Document{ExternalID: entry.ID, Title: derived.Title, URL: entry.URL, ContentType: "application/json", Raw: raw}
		if err := sink.Document(ctx, source, doc, derived); err != nil {
			return err
		}
	}
	return nil
}

func kevEnrichment(entry kevEntry) EntityEnrichment {
	payload, _ := json.Marshal(struct {
		DateAdded  string `json:"date_added"`
		DueDate    string `json:"due_date"`
		Ransomware string `json:"known_ransomware_campaign_use"`
	}{entry.DateAdded, entry.DueDate, entry.Ransomware})
	return EntityEnrichment{Kind: "cve", Key: normalizeCVE(entry.CVEID), ValueKind: "cisa_kev", Data: payload, ObservedAt: time.Now().UTC().Format(time.RFC3339)}
}
