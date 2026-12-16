package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestAffectedURLsInMarkdownAndCSVExports(t *testing.T) {
	urls := []string{"https://app.example.test/api/orders/42", "https://app.example.test/a`b"}
	f := &db.DBFinding{ID: 12, Name: "BOLA", Severity: "high", AffectedURLs: urls, CreatedAt: time.Unix(1, 0)}

	for name, md := range map[string]string{
		"summary export":        FindingsMarkdown([]*db.DBFinding{f}, time.Unix(2, 0)),
		"single-finding export": SingleFindingMarkdown(f, time.Unix(2, 0)),
	} {
		if !strings.Contains(md, "- **Affected URLs**:\n  - `https://app.example.test/api/orders/42`\n  - `https://app.example.test/a%60b`\n") {
			t.Errorf("%s missing affected URLs list:\n%s", name, md)
		}
	}
	if md := SingleFindingMarkdown(&db.DBFinding{ID: 13, Name: "x"}, time.Unix(2, 0)); strings.Contains(md, "Affected URLs") {
		t.Errorf("export with no affected URLs printed the heading:\n%s", md)
	}

	// Task report renders the list from the quality lookup.
	row := db.FindingQuality{FindingMeta: db.FindingMeta{ID: 12, AffectedURLs: urls}, VerificationStatus: db.VerificationUnverified}
	md := Markdown(Input{Title: "t", Findings: []*db.Node{reportNode(3, "high", "BOLA")}, Quality: map[int64]db.FindingQuality{3: row}})
	if !strings.Contains(md, "- **Affected URLs**:\n  - `https://app.example.test/api/orders/42`\n  - `https://app.example.test/a%60b`\n") {
		t.Errorf("task report missing affected URLs list:\n%s", md)
	}

	out := FindingsCSV([]*db.DBFinding{f})
	if !bytes.HasPrefix(out, []byte("\xEF\xBB\xBF")) {
		t.Fatal("CSV lost the UTF-8 BOM")
	}
	records, err := csv.NewReader(bytes.NewReader(out[3:])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("rows=%d, want header+1", len(records))
	}
	idx := -1
	for i, name := range records[0] {
		if name == "Affected URLs" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("CSV header missing Affected URLs: %v", records[0])
	}
	if got, want := records[1][idx], strings.Join(urls, "\n"); got != want {
		t.Fatalf("CSV affected URLs = %q, want %q", got, want)
	}
}
