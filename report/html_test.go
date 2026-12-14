package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Shared by html/pdf tests: fixed clock so both exports are byte-stable.
var exportNow = time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

func exportFixtures() []*db.DBFinding {
	f98 := 9.8
	return []*db.DBFinding{
		{ID: 21, Severity: "critical", VulnClass: "xss", Name: `<script>alert(1)</script>`, Summary: "reflected in search param", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{ // no bindings, no CVSS
			ID: 22, Severity: "medium", VulnClass: "rce", Name: "cmd exec via header", Summary: "", CreatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		},
		{ID: 23, Severity: "high", VulnClass: "sqli", Name: "SQLi admin", CvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CvssScore: &f98,
			TrafficBindings: []db.FindingTrafficBinding{{Snapshot: db.TrafficEvidenceSnapshot{URL: "https://victim.tld/q"}}},
			CreatedAt:       time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
	}
}

// No canary verdict is computed in this build (CanaryMatched is never set), so
// the markdown export must not print "Canary: absent" on every scored finding.
func TestFindingsMarkdownNoCanaryLine(t *testing.T) {
	md := FindingsMarkdown(exportFixtures(), exportNow)
	if !strings.Contains(md, "- **CVSS**: ") {
		t.Fatal("fixture lost its CVSS line")
	}
	if strings.Contains(md, "Canary") {
		t.Fatalf("markdown prints an uncomputed canary verdict:\n%s", md)
	}
}

func TestFindingsHTML(t *testing.T) {
	out := FindingsHTML(exportFixtures(), exportNow)
	if !strings.Contains(out, `<!doctype html>`) {
		t.Fatal("missing lowercase doctype")
	}
	if !strings.Contains(out, "ARTEx findings — 3 items") {
		t.Fatalf("header count missing; got head %q", out[:min(200, len(out))])
	}
	if !strings.Contains(out, "generated 2026-12-04T15:00:00Z") {
		t.Fatalf("generation timestamp missing (RFC3339 UTC)")
	}
	if !strings.Contains(out, "SQLi admin") || !strings.Contains(out, "cmd exec via header") {
		t.Fatal("finding titles missing")
	}
	// injection escape: the literal <script> from the name must be entity-escaped
	if strings.Contains(strings.ToLower(out), "<script>alert") {
		t.Fatal("unescaped script tag rendered as HTML")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped script name missing")
	}
	if !strings.Contains(out, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") {
		t.Fatal("CVSS vector line missing")
	}
	// zero-JS page: the only <script allowed is inside escaped text above
	if i := strings.Index(strings.ToLower(out), "<script"); i >= 0 {
		t.Fatalf("page must be zero-JS, found <script at byte %d", i)
	}
	if !strings.Contains(out, `<style>`) || strings.Count(out, `<style>`) != 1 {
		t.Fatal("exactly one inline <style> block expected")
	}
	if out2 := FindingsHTML(exportFixtures(), exportNow); out2 != out {
		t.Fatal("two calls must produce identical output")
	}
}
