package report

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A blockquote line whose content sanitization empties must be read as text,
// not indexed: "> " and ">\t" left summarySeparator with an empty string.
func TestSummarySeparatorAcceptsBlankInput(t *testing.T) {
	for _, in := range []string{"", " ", "\t", "  \t "} {
		if summarySeparator(in) {
			t.Errorf("summarySeparator(%q) reported a separator", in)
		}
	}
}

// A list item can carry a copied section marker. Goldmark renders the heading
// or the break inside the item, which reads as a report section of its own.
func TestFindingSummaryDoesNotAddSectionsFromListMarkers(t *testing.T) {
	baseHeadings, baseBreaks, baseLists := markdownBlocks(t, FindingsMarkdown([]*db.DBFinding{{Name: "Planning notes"}}, time.Time{}))
	for _, tc := range []struct {
		name, summary string
	}{
		{"quote marker with trailing spaces", "Review notes\n\n>  "},
		{"quote marker with a tab", "Review notes\n\n>\t"},
		{"heading inside a list item", "Review notes\n\n- ## Copied heading"},
		{"heading inside an ordered item", "Review notes\n\n1. ## Copied heading"},
		{"divider inside a list item", "Review notes\n\n- ---"},
		{"spaced divider inside a list item", "Review notes\n\n- * * *"},
		{"heading inside a quoted list item", "Review notes\n\n> - ## Copied heading"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := FindingsMarkdown([]*db.DBFinding{{Name: "Planning notes", Summary: tc.summary}}, time.Time{})
			h, b, l := markdownBlocks(t, out)
			if h != baseHeadings {
				t.Errorf("headings moved: got %d, want %d", h, baseHeadings)
			}
			if b != baseBreaks {
				t.Errorf("thematic breaks moved: got %d, want %d", b, baseBreaks)
			}
			if l < baseLists {
				t.Errorf("lists dropped: got %d, want at least %d", l, baseLists)
			}
		})
	}
}
