package report

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The provenance appendix carries the run's cost and evidence trail, so a
// deliverable can be audited without the live panel (H5).
func TestMarkdownRendersProvenance(t *testing.T) {
	md := Markdown(Input{Title: "t", Provenance: &Provenance{
		Models:              []string{"gpt-x"},
		WallTime:            90 * time.Minute,
		InputTokens:         10,
		OutputTokens:        5,
		CacheReadTokens:     3,
		CacheWriteTokens:    2,
		ToolCalls:           7,
		ToolErrors:          2,
		EgressDeniedHosts:   []string{"blocked.example", "internal.example"},
		MCPHealth:           []string{"rea: ok", "browser: down (connect: refused)"},
		BoundEvidence:       []string{"finding #12: ex-1, ex-2"},
	}})
	for _, want := range []string{
		"## Run provenance",
		"**Models**: gpt-x",
		"**Wall time**: 1h30m0s",
		"**Tokens**: input 10, output 5, cache read 3, cache write 2",
		"**Tool calls**: 7 (2 failed)",
		"**Egress denials**: 2 host(s): blocked.example, internal.example",
		"MCP health at report time",
		"finding #12: ex-1, ex-2",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
}

func TestMarkdownOmitsProvenanceByDefault(t *testing.T) {
	if md := Markdown(Input{Title: "t"}); strings.Contains(md, "## Run provenance") {
		t.Fatal("provenance rendered without data")
	}
}

func TestProvenanceListsAreBounded(t *testing.T) {
	items := make([]string, reportMaxProvenanceItems+5)
	for i := range items {
		items[i] = fmt.Sprintf("h%d", i)
	}
	md := Markdown(Input{Title: "t", Provenance: &Provenance{BoundEvidence: items}})
	if !strings.Contains(md, "and 5 more") {
		t.Fatalf("overflow not counted:\n%s", md)
	}
}
