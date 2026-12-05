package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

// Byte-identity of every report and export with the detection feature off (issue #93): the functions are called
// without detection data, exactly as before the feature existed, and their output is compared with files that were
// written by the code of that time. UPDATE_GOLDEN=1 rewrites them; do that only for a change that is meant to
// change the output without detections.

func goldenFindings() []*db.DBFinding {
	t0 := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	return []*db.DBFinding{
		{ID: 7, VulnClass: "sqli", Name: "SQL injection in /login", Severity: "high", Status: "confirmed", Summary: "The id parameter is concatenated.",
			Evidence: "GET /login?id=1' -> 500", Report: "Detailed text.", CreatedAt: t0, TaskDescription: "lab web", TicketID: "SEC-1"},
		{ID: 9, VulnClass: "xss", Name: "Reflected XSS", Severity: "medium", Status: "pending", Summary: "q is reflected.", CreatedAt: t0.Add(time.Hour)},
		{ID: 11, VulnClass: "info", Name: "", Severity: "", Status: "", CreatedAt: t0.Add(2 * time.Hour)},
	}
}

func goldenNodes() []*db.Node {
	mk := func(id int64, p map[string]any) *db.Node {
		raw, _ := json.Marshal(p)
		return &db.Node{ID: id, Kind: db.KindFinding, Payload: raw}
	}
	return []*db.Node{
		mk(1, map[string]any{"vulnclass": "sqli", "name": "SQL injection", "severity": "high", "summary": "s1", "evidence": map[string]any{"poc": "curl x"}}),
		mk(2, map[string]any{"vulnclass": "xss", "name": "XSS", "severity": "medium", "summary": "s2"}),
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(got) {
		t.Errorf("%s differs from the golden file:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestOutputWithoutDetectionDataIsUnchanged(t *testing.T) {
	now := time.Date(2026, 11, 4, 9, 30, 0, 0, time.UTC)
	fs := goldenFindings()
	checkGolden(t, "off_findings.md", []byte(FindingsMarkdown(fs, now)))
	checkGolden(t, "off_single.md", []byte(SingleFindingMarkdown(fs[0], now)))
	csv, err := FindingsCSV(fs)
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "off_findings.csv", csv)
	checkGolden(t, "off_task_report.md", []byte(Markdown(Input{Title: "lab web", Goal: "find bugs", GeneratedAt: now,
		AssetCounts: map[string]int{"ip": 2, "app": 1}, Findings: goldenNodes()})))
}
