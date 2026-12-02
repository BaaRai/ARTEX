package reportmodels

import (
	"strings"
	"testing"
)

func TestRenderIncludesModelSectionsAndFindings(t *testing.T) {
	model := Model{
		Name:       "Test Model",
		Provider:   "Test Provider",
		ReportType: "pentest",
		Industry:   "cross-industry",
		Source:     "test",
		SourceURL:  "https://example.invalid/report",
		Sections:   []string{"executive_summary", "findings_summary", "detailed_findings", "remediation_roadmap"},
	}
	in := Input{
		Title: "Assessment Report",
		Scope: []string{"app.example.test"},
		Findings: []Finding{{
			Title: "SQL injection", Severity: "critical", Description: "Untrusted input reaches SQL.",
			Impact: "Database compromise", Evidence: "GET /id=1'", Remediation: "Use parameterized queries.",
			References: []string{"CWE-89"},
		}},
	}
	out := Render(model, in)
	for _, want := range []string{
		"# Assessment Report", "Executive summary", "Findings summary", "Detailed findings",
		"Remediation roadmap", "SQL injection", "critical", "CWE-89", "Test Provider",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered report missing %q", want)
		}
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"HIGH":  "high",
		"info":  "informational",
		"weird": "unrated",
	}
	for in, want := range cases {
		if got := normalizeSeverity(in); got != want {
			t.Fatalf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestToolMetas(t *testing.T) {
	metas := ToolMetas()
	want := map[string]bool{
		"reports_catalog":  false,
		"reports_generate": false,
		"reports_list":     false,
		"reports_get":      false,
	}
	for _, meta := range metas {
		if _, ok := want[meta.Name]; ok {
			want[meta.Name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Fatalf("missing tool metadata for %s", name)
		}
	}
}
