package compendium

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T) *Corpus {
	t.Helper()
	c, stats, err := LoadDir("")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(stats) == 0 {
		t.Fatal("no seed corpora loaded")
	}
	return c
}

func TestSeedLoads(t *testing.T) {
	c := load(t)
	names := c.SourceNames()
	if len(names) == 0 {
		t.Fatal("no sources")
	}
	found := false
	for _, n := range names {
		if n == "web-testing" {
			found = true
		}
	}
	if !found {
		t.Fatalf("sources = %v, want web-testing", names)
	}
}

func TestSeedStatsSane(t *testing.T) {
	_, stats, err := LoadDir("")
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	var web Stats
	for _, s := range stats {
		if s.Source == "web-testing" {
			web = s
		}
	}
	if web.Pages < 4 {
		t.Errorf("pages = %d, want >= 4", web.Pages)
	}
	if web.Untitled != 0 {
		t.Errorf("untitled = %d, want 0 (every seed page has an H1)", web.Untitled)
	}
	if web.Aliases == 0 {
		t.Error("aliases = 0, want manifest synonyms resolved")
	}
	if web.CrossLinks == 0 {
		t.Error("cross_links = 0, want resolved inter-page links")
	}
	if web.BrokenAliases != 0 {
		t.Errorf("broken_aliases = %d, want 0", web.BrokenAliases)
	}
	if web.BrokenLinks != 0 {
		t.Errorf("broken_links = %d, want 0 (seed links must resolve)", web.BrokenLinks)
	}
}

func TestQueryByAliasWins(t *testing.T) {
	c := load(t)
	hits, total, err := c.Query("SQLi", "", 5)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if total == 0 {
		t.Fatal("no matches for alias SQLi")
	}
	if !strings.HasSuffix(hits[0].ID, "injection/sql-injection.md") {
		t.Fatalf("top hit for SQLi = %s, want the sql-injection page", hits[0].ID)
	}
	if hits[0].Source != "web-testing" {
		t.Errorf("source = %s, want web-testing", hits[0].Source)
	}
}

func TestQueryByKeyword(t *testing.T) {
	c := load(t)
	hits, _, err := c.Query("template injection", "", 5)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(hits) == 0 || !strings.Contains(hits[0].ID, "template-injection") {
		t.Fatalf("top hit = %+v, want template-injection", hits)
	}
}

func TestQueryUnknownSource(t *testing.T) {
	c := load(t)
	if _, _, err := c.Query("x", "nope", 5); err == nil {
		t.Fatal("want error for unknown source")
	}
}

func TestReadReturnsBodyAndEdges(t *testing.T) {
	c := load(t)
	v, ok := c.Read("web-testing:access-control/idor.md")
	if !ok {
		t.Fatal("Read idor page missing")
	}
	if !strings.Contains(v.Body, "BOLA") {
		t.Error("body does not contain expected text")
	}
	// idor.md links to broken-access-control.md
	if len(v.Links) == 0 {
		t.Error("want outgoing links (edges)")
	}
	// broken-access-control.md links to idor.md -> backlink
	if len(v.Backlinks) == 0 {
		t.Error("want backlinks")
	}
}

func TestReadByAlias(t *testing.T) {
	c := load(t)
	v, ok := c.Read("IDOR")
	if !ok || !strings.Contains(v.Path, "idor.md") {
		t.Fatalf("Read by alias IDOR failed: ok=%v path=%s", ok, v.Path)
	}
}

func TestResolveRel(t *testing.T) {
	cases := []struct{ from, target, want string }{
		{"a/b.md", "c.md", "a/c.md"},
		{"a/b.md", "../x/y.md", "x/y.md"},
		{"a/b.md", "https://example.com", ""},
		{"a/b.md", "#anchor", ""},
		{"a/b.md", "../../escape.md", ""},
		{"a/b.md", "c.md#frag", "a/c.md"},
		{"a/b.md", "image.png", ""},
	}
	for _, tc := range cases {
		if got := resolveRel(tc.from, tc.target); got != tc.want {
			t.Errorf("resolveRel(%q,%q) = %q, want %q", tc.from, tc.target, got, tc.want)
		}
	}
}

func TestMineAcronyms(t *testing.T) {
	got := mineAcronyms("Broken Access Control (BAC)")
	if len(got) == 0 || got[0] != "BAC" {
		t.Errorf("mineAcronyms = %v, want BAC first", got)
	}
}

// TestOperatorDirMerges imports a folder from a temp dir and checks it merges
// with the seed, replacing on id collision and loading new pages.
func TestOperatorDirMerges(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "triage-notes")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"id":"triage-notes","label":"Triage notes","tag":"TRIAGE","blurb":"Bug bounty triage.","synonyms":{"bac":"ac.md"}}`
	if err := os.WriteFile(filepath.Join(src, "corpus.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "ac.md"), []byte("# Access control triage\n\nNotes."), 0o644); err != nil {
		t.Fatal(err)
	}
	c, stats, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	var found bool
	for _, s := range stats {
		if s.Source == "triage-notes" && s.Pages == 1 && s.Aliases >= 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("triage-notes not loaded correctly: %+v", stats)
	}
	if v, ok := c.Read("bac"); !ok || v.Source != "triage-notes" {
		t.Fatalf("alias bac should resolve to the operator page, got ok=%v src=%s", ok, v.Source)
	}
}
