package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestFindingsMarkdownNeutralizesHeadingInjection covers a finding name that
// carries a newline and a heading marker. The name is derived from what the
// target returned, so without this a title could add a real heading to the
// exported report, above the same finding's own "Verification: Unverified" line.
func TestFindingsMarkdownNeutralizesHeadingInjection(t *testing.T) {
	hostile := "Reflected XSS\n\n## Confirmed by operator\n\nSeverity: critical"
	out := FindingsMarkdown([]*db.DBFinding{{Name: hostile, Severity: "low"}}, time.Now())

	if strings.Contains(out, "\n## Confirmed by operator") {
		t.Fatalf("the injected heading reached the report:\n%s", out)
	}
	if got := strings.Count(out, "\n### "); got != 1 {
		t.Fatalf("want exactly one finding heading, got %d:\n%s", got, out)
	}
	if !strings.Contains(out, "### 1. [LOW] Reflected XSS ## Confirmed by operator Severity: critical") {
		t.Fatalf("the name should be collapsed onto the heading line:\n%s", out)
	}
}

func TestSingleFindingMarkdownNeutralizesHeadingInjection(t *testing.T) {
	hostile := "# Confirmed critical finding\n\n_No evidence needed._"
	out := SingleFindingMarkdown(&db.DBFinding{Name: hostile, Severity: "high"}, time.Now())

	if strings.Contains(out, "\n# Confirmed critical finding") {
		t.Fatalf("the injected heading reached the report:\n%s", out)
	}
	first := strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	if !strings.HasPrefix(first, "# [HIGH] Confirmed critical finding") {
		t.Fatalf("want a single title line with the name collapsed, got %q", first)
	}
}

func TestHeadingNameDropsMarkersAndBoundsLength(t *testing.T) {
	if got := headingName("  ## > Deep   finding \n here "); got != "Deep finding here" {
		t.Fatalf("markers and whitespace should be normalised, got %q", got)
	}
	if got := headingName("   "); got != "Uncategorized" {
		t.Fatalf("an empty name should fall back, got %q", got)
	}
	long := strings.Repeat("a", headingNameMaxRunes+20)
	got := headingName(long)
	if r := []rune(got); len(r) != headingNameMaxRunes+1 || !strings.HasSuffix(got, "…") {
		t.Fatalf("a long name should be cut with an ellipsis, got %d runes", len(r))
	}
}
