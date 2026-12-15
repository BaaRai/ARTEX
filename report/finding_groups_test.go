package report

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingAssetReports(t *testing.T) {
	groups := []FindingAssetGroup{
		{ID: "10", Type: "service", Label: "=UNTRUSTED()\nheading", Findings: []*db.DBFinding{
			{ID: 1, Name: "Low", Severity: "low", Report: "complete low report"},
			{ID: 2, Name: "High", Severity: "high", Report: "complete high report"},
		}},
		{Label: "Unassigned", Findings: []*db.DBFinding{{ID: 3, Name: "Unassigned finding", Severity: "medium"}}},
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(FindingsCSVByAsset(groups)), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 4 || rows[1][2] != "'=UNTRUSTED()\nheading" || rows[1][4] != "High" || rows[3][2] != "Unassigned" {
		t.Fatalf("group metadata/formula escaping/severity order: %v %v", rows, err)
	}
	md := FindingsMarkdownByAsset(groups, time.Unix(0, 0))
	if strings.Count(md, "# Asset:") != 2 || !strings.Contains(md, "complete high report") || !strings.Contains(md, "Unassigned finding") || strings.Contains(md, "\nheading") {
		t.Fatalf("invalid grouped Markdown: %s", md)
	}
	if !strings.Contains(FindingsMarkdownByAsset(nil, time.Unix(0, 0)), "No matching vulnerabilities") {
		t.Fatal("empty export lost its message")
	}
}
