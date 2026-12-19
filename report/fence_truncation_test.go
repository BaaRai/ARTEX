package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CommonMark 4.5 requires a closing fence of the same character and at least
// the opening length. Shorter runs and runs followed by text are code content.
// Exercise the actual capped task-report path, including a following finding.
// https://spec.commonmark.org/0.31.2/#fenced-code-blocks
func TestTaskReportTruncationPreservesFenceDelimiters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
		closer string
	}{
		{"long backticks containing a shorter run", "````text\n```\n", "````"},
		{"noninitial ordered marker after prose", "paragraph\n2. ~~~text\n   code\n   ~~~\n", "~~~"},
		{"list padding with tab", "- \t~~~text\n    sample\n  ~~~\n", "~~~"},
		{"heading in list then top-level fence", "- item\n  ---\ntext\n\n  ~~~text\n", "~~~"},
		{"literal list content then top-level fence", "- ```\n  example\ntext\n\n  ~~~text\n", "~~~"},
		{"five backticks", "`````text\n", "`````"},
		{"windows line endings", "````text\r\n```\r\n", "````"},
		{"carriage-return line endings", "````text\r```\r", "````"},
		{"tilde fence", "~~~text\n", "~~~"},
		{"other fence type inside tildes", "~~~~text\n```\n", "~~~~"},
		{"backtick run followed by text is not a close", "```text\n```still code\n", "```"},
		{"four-space closing run is code content", "````text\n    ````\n", "````"},
		{"closed long fence containing shorter run", "````text\n```\n````\n", ""},
		{"longer closing fence", "````text\ncode\n````` \t\n", ""},
		{"four-space indented run is not an opener", "    ```text\n", ""},
		{"tab-indented run is not an opener", "\t```text\n", ""},
		{"backtick in opening info is not a fence", "```not`a-fence\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "## Evidence\n\n" + tc.prefix + strings.Repeat("captured payload\n", reportMaxReportBytes)
			md := Markdown(Input{
				Title:    "fence truncation",
				Findings: []*db.Node{reportNode(1, "high", "first finding"), reportNode(2, "low", "later finding")},
				Quality: map[int64]db.FindingQuality{
					1: {FindingMeta: db.FindingMeta{ID: 1}, Report: body},
				},
			})
			detail := strings.Index(md, "**Detailed report:**")
			note := strings.Index(md, "_Detailed report truncated at 8 KiB")
			if detail < 0 || note < detail {
				t.Fatalf("missing capped report or truncation notice:\n%s", md)
			}
			want := "**Detailed report:**\n\n" + strings.TrimSpace(body[:reportMaxReportBytes])
			if tc.closer != "" {
				want += "\n" + tc.closer
			}
			want += "\n\n"
			if md[detail:note] != want {
				t.Errorf("truncated report did not preserve its fence: want appended delimiter %q", tc.closer)
			}
			if !strings.Contains(md[note:], "### 2. [LOW] later finding") {
				t.Fatal("following finding was lost")
			}
		})
	}
}

// A fence can already be open at the end of a short report. The next heading
// must be outside that block in both documents that combine findings.
func TestEmbeddedReportFenceBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, body, suffix string
	}{
		{"opener at EOF", "   ````", "\n````"},
		{"empty closed block", "~~~\n~~~", ""},
		{"blank first content line", "text\n\n  ~~~~md\n\n  sample", "\n~~~~"},
		{"blockquote ends the block", "> ~~~text\n> sample", ""},
		{"short report", "~~~text\nsample", "\n~~~"},
		{"shorter inner run", "````md\r\n```\r\nsample", "\n````"},
		{"closed fence", "~~~text\nsample\n~~~~", ""},
		{"bullet with fence", "- ~~~text\n  sample\n  ~~~", ""},
		{"list after setext heading", "Example\n=======\n2. ~~~text\n   sample\n   ~~~", ""},
		{"list after short underline", "Example\n-\n2. ~~~text\n   sample\n   ~~~", ""},
		{"ordered item with fence", "1. ```text\n   sample\n   ```", ""},
		{"list ends the block", "- example\n\n  ~~~text\n  sample", ""},
		{"dedented fence", "- example\n\n ~~~text\nsample", "\n~~~"},
		{"nested list", "- parent\n  - child\n\n    ~~~text\n    sample", ""},
		{"indented continuation", "- item\n      ---\ntext\n\n  ~~~text\n  sample", ""},
		{"indented code after heading", "- item\n  ---\n      code\ntext\n\n  ~~~text\nsample", "\n~~~"},
		{"lazy continuation", "- item\nmore text\n\n  ~~~text\n  sample", ""},
		{"new paragraph", "- item\n\nmore text\n\n  ~~~text\nsample", "\n~~~"},
		{"thematic break", "- - -\n\n  ~~~text\nsample", "\n~~~"},
		{"paragraph after list block", "- ~~~text\n  sample\n  ~~~\ntext\n\n  ~~~text\ncode\n~~~", ""},
		{"blank line with spaces", "- note\n    \ntext\n\n  ~~~text\ncode\n~~~", ""},
		{"inline code in continuation", "- See\n`example` below\n\n  ~~~text\n  sample\n    ~~~", ""},
		{"block HTML", "<div>\n~~~\n</div>\n\ntext", ""},
		{"after block HTML", "<div>\n~~~\n</div>\n\n~~~text\nsample", "\n~~~"},
		{"autolink in list", "- item\n<https://example.com>\n\n  ~~~text\n  sample", ""},
		{"invalid opener in list", "- item\n  ```not`fence\ntext\n\n  ~~~text\n  sample", ""},
		{"hash in list", "- item\n#notheading\n\n  ~~~text\n  sample", ""},
		{"ordered list following bullet", "- a\n2. b\n  ```\nx", "\n```"},
		{"quoted angle bracket", "<custom title=\"a>b\">\n~~~\n</custom>\n\ntext", ""},
		{"missing attribute value", "<custom x=>\n~~~\nsample", "\n~~~"},
		{"malformed closing tag", "</custom attr>\n~~~\nsample", "\n~~~"},
		{"standalone tag", "<example>\n~~~\n</example>\n\ntext", ""},
		{"processing instruction", "<?example\n~~~text\n?>", ""},
		{"declaration", "<!DOCTYPE\n~~~text\n>", ""},
		{"CDATA", "<![CDATA[\n~~~text\n]]>", ""},
		{"HTML comment", "<!--\n~~~text\n-->", ""},
		{"preformatted example", "<pre>\n~~~text\n</pre>", ""},
		{"comment in code", "~~~text\n<!--\n~~~", ""},
		{"list marker in code", "~~~text\n- example\n  ~~~", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			task := Markdown(Input{
				Findings: []*db.Node{reportNode(1, "high", "first"), reportNode(2, "low", "second")},
				Quality:  map[int64]db.FindingQuality{1: {Report: tc.body}},
			})
			first := &db.DBFinding{Name: "first", Severity: "high", Report: tc.body}
			bulk := FindingsMarkdown([]*db.DBFinding{first, {Name: "second", Severity: "low"}}, time.Time{})
			want := "**Detailed report:**\n\n" + tc.body + tc.suffix + "\n\n---\n\n### 2. [LOW] second"
			for label, md := range map[string]string{"task": task, "combined export": bulk} {
				if !strings.Contains(md, want) {
					t.Errorf("%s: expected boundary %q", label, want)
				}
			}
			if md := SingleFindingMarkdown(first, time.Time{}); !strings.HasSuffix(md, tc.body+"\n\n") {
				t.Error("standalone export changed the original body")
			}
		})
	}
}

func TestUncappedReportFenceAfterTaskLimit(t *testing.T) {
	body := strings.Repeat("x", reportMaxReportBytes) + "\n\n~~~text\nsample"
	md := FindingsMarkdown([]*db.DBFinding{
		{Name: "first", Severity: "high", Report: body},
		{Name: "second", Severity: "low"},
	}, time.Time{})
	if !strings.Contains(md, body+"\n~~~\n\n---\n\n### 2. [LOW] second") {
		t.Error("combined export should keep the full body and close its last fence")
	}
}

func TestOpenFenceBeforeCoverage(t *testing.T) {
	md := Markdown(Input{
		Findings: []*db.Node{reportNode(1, "high", "first")},
		Quality:  map[int64]db.FindingQuality{1: {Report: "~~~text\nsample"}},
		Coverage: &db.CoverageLedger{},
	})
	if !strings.Contains(md, "sample\n~~~\n\n## Coverage gaps") {
		t.Error("the last finding's code block should end before coverage")
	}
}
