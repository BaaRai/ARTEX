package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Onda 2.1: the exported Markdown states the canary verdict for every
// finding, directly after "Found at": "matched" means the target echoed the
// task's own planted token (strong evidence); "absent" means the captured
// evidence never quoted it.

var canaryFoundAtLine = "- **Found at**: " + time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).Format("2006-01-02 15:04:05")

// assertCanaryLineAfterFoundAt checks the markdown line immediately after the
// Finding's "Found at" bullet is the expected Canary bullet.
func assertCanaryLineAfterFoundAt(t *testing.T, md, wantWord string) {
	t.Helper()
	idx := strings.Index(md, canaryFoundAtLine)
	if idx < 0 {
		t.Fatalf("markdown lacks the Found at line:\n%s", md)
	}
	rest := md[idx+len(canaryFoundAtLine):]
	want := "\n- **Canary**: " + wantWord + "\n" // the \n closes the Found at line itself
	if !strings.HasPrefix(rest, want) {
		got := rest
		if i := strings.IndexByte(got, '\n'); i >= 0 {
			got = got[:i+1]
		}
		t.Fatalf("line after Found at = %q, want %q", got, want)
	}
}

func TestCanaryMarkdownLineInFindingsMarkdown(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	md := FindingsMarkdown([]*db.DBFinding{{
		ID: 1, Severity: "medium", VulnClass: "xss", Status: "pending", ReportState: "none",
		Summary: "reflected token", Evidence: "r1: ok", CanaryMatched: true, CreatedAt: now,
	}}, now)
	assertCanaryLineAfterFoundAt(t, md, "matched")
}

func TestCanaryMarkdownLineInSingleFinding(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	md := SingleFindingMarkdown(&db.DBFinding{
		ID: 2, Severity: "low", VulnClass: "sqli", Status: "pending", ReportState: "none",
		Summary: "no echo", Evidence: "r1: none", CreatedAt: now,
	}, now)
	assertCanaryLineAfterFoundAt(t, md, "absent")
}
