package db

import (
	"strings"
	"testing"
)

// A program page is pasted as it reads: headings, bullets, wildcards, a couple
// of specific hosts, and an excluded list. Every line has to come out as either
// a task scope row or a block rule, with nothing silently dropped.
func TestParseProgramScopeMapsBothLists(t *testing.T) {
	in := strings.Join([]string{
		"In scope",
		"- *.example.com",
		"- api.example.org",
		"- 203.0.113.10",
		"- 198.51.100.0/24",
		"- https://portal.example.net/login",
	}, "\n")
	out := strings.Join([]string{
		"Out of scope",
		"- admin.example.com",
		"- *.thirdparty.example",
		"- 192.0.2.0/24",
		"- https://status.example.com/incidents",
	}, "\n")

	parsed := ParseProgramScope(in, out)
	if len(parsed.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", parsed.Issues)
	}

	want := []ProgramScopeEntry{
		{Direction: ProgramDirectionIn, Line: 2, Raw: "*.example.com", Kind: "root_domain", Value: "example.com"},
		{Direction: ProgramDirectionIn, Line: 3, Raw: "api.example.org", Kind: "subdomain", Value: "api.example.org"},
		{Direction: ProgramDirectionIn, Line: 4, Raw: "203.0.113.10", Kind: "ip", Value: "203.0.113.10/32"},
		{Direction: ProgramDirectionIn, Line: 5, Raw: "198.51.100.0/24", Kind: "cidr", Value: "198.51.100.0/24"},
		{Direction: ProgramDirectionIn, Line: 6, Raw: "https://portal.example.net/login", Kind: "subdomain", Value: "portal.example.net"},
		{Direction: ProgramDirectionOut, Line: 2, Raw: "admin.example.com", Kind: "exact_domain", Value: "admin.example.com"},
		{Direction: ProgramDirectionOut, Line: 3, Raw: "*.thirdparty.example", Kind: "domain_suffix", Value: "thirdparty.example"},
		{Direction: ProgramDirectionOut, Line: 4, Raw: "192.0.2.0/24", Kind: "cidr", Value: "192.0.2.0/24"},
		{Direction: ProgramDirectionOut, Line: 5, Raw: "https://status.example.com/incidents", Kind: "exact_url", Value: "https://status.example.com/incidents"},
	}
	if len(parsed.Entries) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(parsed.Entries), len(want), parsed.Entries)
	}
	for i, w := range want {
		got := parsed.Entries[i]
		if got.Direction != w.Direction || got.Line != w.Line || got.Raw != w.Raw || got.Kind != w.Kind || got.Value != w.Value {
			t.Errorf("entry %d = %+v, want %+v", i, got, w)
		}
	}
}

// A domain in the excluded list has to cover the domain and its subdomains,
// otherwise an operator reads "example.com is out of scope" and the task still
// tests www.example.com.
func TestParseProgramScopeOutOfScopeDomainCoversSubdomains(t *testing.T) {
	parsed := ParseProgramScope("example.com", "- example.com\n- *.example.net")
	if len(parsed.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", parsed.Issues)
	}
	for _, entry := range parsed.OutOfScope() {
		if entry.Kind != "domain_suffix" {
			t.Fatalf("%s became %s, want domain_suffix", entry.Raw, entry.Kind)
		}
	}
}

// A single host in scope stays a single host: widening it to the registrable
// domain would put the rest of the program's out-of-scope estate in scope.
func TestParseProgramScopeKeepsSingleHostNarrow(t *testing.T) {
	parsed := ParseProgramScope("api.example.com", "")
	if len(parsed.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(parsed.Entries))
	}
	if got := parsed.Entries[0]; got.Kind != "subdomain" || got.Value != "api.example.com" {
		t.Fatalf("got %+v, want a subdomain row for api.example.com", got)
	}
}

func TestParseProgramScopeReportsUnreadableLines(t *testing.T) {
	parsed := ParseProgramScope("example.com\nthis line is prose, not a host\n*.api.example.com", "")
	if len(parsed.Entries) != 1 {
		t.Fatalf("got %d entries, want only the readable one: %+v", len(parsed.Entries), parsed.Entries)
	}
	if len(parsed.Issues) != 2 {
		t.Fatalf("got %d issues, want 2: %+v", len(parsed.Issues), parsed.Issues)
	}
	if parsed.Issues[0].Line != 2 {
		t.Errorf("first issue is on line %d, want 2", parsed.Issues[0].Line)
	}
	if !strings.Contains(parsed.Issues[1].Error, "wildcard") {
		t.Errorf("wildcard issue = %q, want a wildcard explanation", parsed.Issues[1].Error)
	}
}

func TestParseProgramScopeWarnsWhenBothListsCoverTheSameHost(t *testing.T) {
	parsed := ParseProgramScope("*.example.com", "example.com")
	if len(parsed.Warnings) != 1 {
		t.Fatalf("got %d warnings, want 1: %+v", len(parsed.Warnings), parsed.Warnings)
	}
	if !strings.Contains(parsed.Warnings[0].Message, "blocks it") {
		t.Errorf("warning = %q, want it to name the conflicting lines", parsed.Warnings[0].Message)
	}
}

func TestParseProgramScopeDeduplicatesRepeatedLines(t *testing.T) {
	parsed := ParseProgramScope("example.com\nexample.com\nhttps://example.com/", "")
	if len(parsed.Entries) != 1 {
		t.Fatalf("got %d entries, want 1: %+v", len(parsed.Entries), parsed.Entries)
	}
	if len(parsed.Warnings) != 2 {
		t.Fatalf("got %d warnings, want 2: %+v", len(parsed.Warnings), parsed.Warnings)
	}
}

func TestParseProgramScopeTextNeedsAHeading(t *testing.T) {
	if _, err := ParseProgramScopeText("example.com\napi.example.com"); err == nil {
		t.Fatal("want an error when the pasted box has no heading")
	}
	parsed, err := ParseProgramScopeText("## In scope\n- example.com\n\n### Out of scope:\n- admin.example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed.InScope()) != 1 || len(parsed.OutOfScope()) != 1 {
		t.Fatalf("got %d in scope and %d out of scope entries, want 1 and 1", len(parsed.InScope()), len(parsed.OutOfScope()))
	}
}

func TestCleanProgramScopeLine(t *testing.T) {
	cases := map[string]string{
		"- example.com":          "example.com",
		"*  example.com ,":       "example.com",
		"1. example.com":         "example.com",
		"2) example.com;":        "example.com",
		"• example.com":          "example.com",
		"   ":                    "",
		"1.2.3.4":                "1.2.3.4",
		"2024. report.example":   "2024. report.example",
		"\ufeff- example.com":    "example.com",
		"- - - example.com":      "example.com",
		"https://example.com/a":  "https://example.com/a",
		"  example.com\t":        "example.com",
		"- 198.51.100.0/24 ,":    "198.51.100.0/24",
		"10) *.example.com (in)": "*.example.com (in)",
	}
	for input, want := range cases {
		if got := CleanProgramScopeLine(input); got != want {
			t.Errorf("CleanProgramScopeLine(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestParseProgramScopeCapsLines(t *testing.T) {
	lines := make([]string, 0, MaxProgramScopeLines+1)
	for i := 0; i <= MaxProgramScopeLines; i++ {
		lines = append(lines, "host"+strings.Repeat("a", 3)+string(rune('a'+i%26))+".example.com")
	}
	parsed := ParseProgramScope(strings.Join(lines, "\n"), "")
	if len(parsed.Entries) > MaxProgramScopeLines {
		t.Fatalf("kept %d entries, want at most %d", len(parsed.Entries), MaxProgramScopeLines)
	}
	if len(parsed.Issues) == 0 || !strings.Contains(parsed.Issues[len(parsed.Issues)-1].Error, "lines in one import") {
		t.Fatalf("want a line-cap issue, got %+v", parsed.Issues)
	}
}

func TestParseProgramScopeRejectsOversizedText(t *testing.T) {
	huge := strings.Repeat("example.com\n", MaxProgramScopeTextBytes/5)
	parsed := ParseProgramScope(huge, "")
	if len(parsed.Issues) != 1 || !strings.Contains(parsed.Issues[0].Error, "larger than") {
		t.Fatalf("want one size issue, got %+v", parsed.Issues)
	}
}

// A URL out of scope without a scheme cannot become an exact_url rule that
// would ever match the URL a tool declares, so it is an issue instead of a
// pattern invented from the text.
func TestParseProgramScopeOutOfScopeURLNeedsAScheme(t *testing.T) {
	parsed := ParseProgramScope("", "example.com/admin")
	if len(parsed.Entries) != 0 || len(parsed.Issues) != 1 {
		t.Fatalf("got entries %+v and issues %+v, want one issue", parsed.Entries, parsed.Issues)
	}
}

func TestParseProgramScopeURLOriginBlocksTheHost(t *testing.T) {
	parsed := ParseProgramScope("", "https://admin.example.com/")
	if len(parsed.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", parsed.Issues)
	}
	if len(parsed.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(parsed.Entries))
	}
	if got := parsed.Entries[0]; got.Kind != "exact_domain" || got.Value != "admin.example.com" {
		t.Fatalf("got %+v, want an exact_domain rule for admin.example.com", got)
	}
}

// Line numbers restart in each box, so a message has to say which box it came
// from: "In scope line 2" and "Out of scope line 2" are different lines.
func TestProgramScopeMessagesNameTheSection(t *testing.T) {
	parsed := ParseProgramScope("example.com\nthis line is prose", "admin.example.com\nnot a host either")
	if len(parsed.Issues) != 2 {
		t.Fatalf("got %d issues, want 2: %+v", len(parsed.Issues), parsed.Issues)
	}
	if got, want := parsed.Issues[0].Text(), "In scope line 2: "; got[:len(want)] != want {
		t.Errorf("in-scope issue = %q, want it to start with %q", got, want)
	}
	if got, want := parsed.Issues[1].Text(), "Out of scope line 2: "; got[:len(want)] != want {
		t.Errorf("out-of-scope issue = %q, want it to start with %q", got, want)
	}

	duplicated := ParseProgramScope("example.com\nexample.com", "admin.example.com\nadmin.example.com")
	if len(duplicated.Warnings) != 2 {
		t.Fatalf("got %d warnings, want 2: %+v", len(duplicated.Warnings), duplicated.Warnings)
	}
	if got, want := duplicated.Warnings[0].Text(), "In scope line 2: duplicate of line 1"; got != want {
		t.Errorf("in-scope warning = %q, want %q", got, want)
	}
	if got, want := duplicated.Warnings[1].Text(), "Out of scope line 2: duplicate of line 1"; got != want {
		t.Errorf("out-of-scope warning = %q, want %q", got, want)
	}
}

// A line pasted above the first heading belongs to no list. It used to be
// dropped without a word, so a program page that puts an entry before its
// heading lost that entry and the task was scoped by less than the operator
// saw.
func TestParseProgramScopeTextReportsLinesAboveTheFirstHeading(t *testing.T) {
	parsed, err := ParseProgramScopeText("example.com\nOut of scope\nadmin.example.com")
	if err != nil {
		t.Fatalf("ParseProgramScopeText: %v", err)
	}
	if len(parsed.Issues) != 1 {
		t.Fatalf("want one issue for the line above the heading, got %d: %+v", len(parsed.Issues), parsed.Issues)
	}
	issue := parsed.Issues[0]
	if issue.Line != 1 || issue.Raw != "example.com" {
		t.Fatalf("issue should name line 1 (example.com), got %+v", issue)
	}
	if !strings.Contains(issue.Error, "heading") {
		t.Fatalf("issue should say the line came before a heading, got %q", issue.Error)
	}
	if got := len(parsed.InScope()); got != 0 {
		t.Fatalf("the unassigned line must not become an in-scope entry, got %d", got)
	}
}

// A bare origin that is an address blocks that address, exactly as the bare
// address does. It used to be refused with a hint to use exact_ip.
func TestParseProgramScopeOutOfScopeURLAcceptsAnAddressOrigin(t *testing.T) {
	parsed := ParseProgramScope("", "https://203.0.113.10/")
	if len(parsed.Issues) != 0 {
		t.Fatalf("an address origin must parse, got issues %+v", parsed.Issues)
	}
	out := parsed.OutOfScope()
	if len(out) != 1 || out[0].Kind != "exact_ip" || out[0].Value != "203.0.113.10" {
		t.Fatalf("want exact_ip 203.0.113.10, got %+v", out)
	}
}

// A wildcard out of scope blocks the host the program wrote, not the whole
// registrable domain above it: *.api.example.com must not block www.example.com.
func TestParseProgramScopeOutOfScopeWildcardKeepsItsOwnHost(t *testing.T) {
	parsed := ParseProgramScope("", "*.api.example.com")
	if len(parsed.Issues) != 0 {
		t.Fatalf("a wildcard on a host must parse, got issues %+v", parsed.Issues)
	}
	out := parsed.OutOfScope()
	if len(out) != 1 || out[0].Kind != "domain_suffix" || out[0].Value != "api.example.com" {
		t.Fatalf("want domain_suffix api.example.com, got %+v", out)
	}
	// The block-rule matcher compares on a label boundary (db/asset_intercept_match.go).
	want := DomainSuffixPattern(out[0].Value)
	host := CanonicalInterceptDomain("www.example.com")
	if host == want || strings.HasSuffix(host, "."+want) {
		t.Fatalf("www.example.com must not be blocked by *.api.example.com (pattern %q)", want)
	}
}
