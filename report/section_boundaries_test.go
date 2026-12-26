package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

func markdownBlocks(t *testing.T, md string) (headings, breaks, items int) {
	t.Helper()
	root := goldmark.DefaultParser().Parse(text.NewReader([]byte(md)))
	if err := ast.Walk(root, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			switch n.Kind() {
			case ast.KindHeading:
				headings++
			case ast.KindThematicBreak:
				breaks++
			case ast.KindListItem:
				items++
			}
		}
		return ast.WalkContinue, nil
	}); err != nil {
		t.Fatal(err)
	}
	return
}

func TestFindingSummaryDoesNotAddReportSections(t *testing.T) {
	baseHeadings, baseBreaks, baseLists := markdownBlocks(t, FindingsMarkdown([]*db.DBFinding{{Name: "Planning notes"}}, time.Time{}))
	for _, tc := range []struct {
		name, summary string
		hasList       bool
	}{
		{"heading notation", "Notes copied during review\n\n## Draft heading", false},
		{"one-character underline", "Review notes\r\n=", false},
		{"spaced divider", "Review notes\n\n* * *\n\nMore notes", false},
		{"divider with trailing spaces", "Review notes\n\n___  \n\nMore notes", false},
		{"normal list", "Review notes\n\n- First part\n- Second part", true},
		{"fenced snippet", "A snippet follows:\n\n```text\n## Literal heading\n* * *\n```", false},
		{"quoted snippet", "A quoted snippet:\n\n> ```text\n> ## Literal heading\n> * * *\n> ```", false},
		{"heading inside a blockquote", "A quoted heading:\n\n> ## Copied heading", false},
		{"heading inside a nested blockquote", "A nested quoted heading:\n\n> > ### Deep copied heading", false},
		{"divider inside a blockquote", "A quoted divider:\n\n> * * *", false},
		{"blockquote marker alone", "Review notes\n\n>", false},
		{"blockquote marker with a trailing space", "Review notes\n\n> ", false},
		{"nested blockquote markers alone", "Review notes\n\n>>", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := FindingsMarkdown([]*db.DBFinding{{Name: "Planning notes", Summary: tc.summary}}, time.Time{})
			h, b, l := markdownBlocks(t, out)
			wantLists := baseLists
			if tc.hasList {
				wantLists += 2
			}
			if h != baseHeadings || b != baseBreaks || l != wantLists {
				t.Errorf("got %d headings, %d dividers, %d list items; want %d, %d, %d", h, b, l, baseHeadings, baseBreaks, wantLists)
			}
			if (tc.name == "fenced snippet" || tc.name == "quoted snippet") && !strings.Contains(out, tc.summary) {
				t.Error("the literal fenced snippet changed")
			}
		})
	}
}

func TestTaskReportMetadataStaysInsideItsFields(t *testing.T) {
	quality := map[int64]db.FindingQuality{1: {FindingMeta: db.FindingMeta{Status: "Pending\r\nreview"}}}
	m := Markdown(Input{Title: "February\r\nreview", Goal: "Verify account summaries\nwith regional fixtures", AssetCounts: map[string]int{"local\nfixture": 2},
		Findings: []*db.Node{reportNode(1, "low", "Sample")}, Quality: quality,
		Coverage: &db.CoverageLedger{Completeness: &db.CoverageCompleteness{State: "partial\rcheckpoint", Caveat: "Needs review\nfor older rows"}, Gaps: []db.CoverageGap{{Kind: "needs_follow_up", Surface: "Saved\r\nprofile", RiskArea: "formatting"}}}})
	for _, want := range []string{"February review\n", "- **Task goal**: Verify account summaries with regional fixtures\n", "- Assets: local fixture 2\n", "- **Status**: Pending review\n", "- **Completeness**: partial checkpoint. Needs review for older rows\n", "- needs_follow_up Saved profile formatting\n"} {
		if !strings.Contains(m, want) {
			t.Errorf("missing one-line field %q", want)
		}
	}
}

func TestFindingExportMetadataStaysInsideItsFields(t *testing.T) {
	f := &db.DBFinding{Name: "Sample", VulnClass: "Validation\rcheck", Status: "Needs\r\nreview", ReportState: "Queued\nnow", TaskDescription: "February check\nfollow-up"}
	for _, output := range []struct{ name, text string }{{"combined", FindingsMarkdown([]*db.DBFinding{f}, time.Time{})}, {"standalone", SingleFindingMarkdown(f, time.Time{})}} {
		t.Run(output.name, func(t *testing.T) {
			for _, want := range []string{"- **Class**: Validation check\n", "- **Status**: Needs review\n", "- **Report stage**: Queued now\n", "- **Task**: February check follow-up\n"} {
				if !strings.Contains(output.text, want) {
					t.Errorf("missing one-line field %q", want)
				}
			}
		})
	}
}
