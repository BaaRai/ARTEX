// artex-compendium-check loads the Compendium corpora (the embedded seed plus,
// when configured, the operator's import directory) and exercises the docs_query
// and docs_read lookups, without a database or the running platform. It is a
// quick way to validate a corpus after importing a folder: it prints the
// per-source import report (pages, untitled, aliases, links) and a sample
// query/read so titling and aliasing problems are visible immediately.
//
// Usage:
//
//	artex-compendium-check [-dir <compendium-root>] [-q <query>] [-source <id>]
//
// With no -dir it resolves the configured Compendium directory
// (ARTEX_COMPENDIUM_DIR > config compendium_dir > BaseDir()/compendium); pass -dir to
// point at a specific import root.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/compendium"
	"github.com/Autumn-27/artex/config"
)

func main() {
	dir := flag.String("dir", "", "Compendium root directory (default: the configured one)")
	query := flag.String("q", "SQLi", "sample query to run")
	source := flag.String("source", "", "restrict the sample query to one corpus id")
	flag.Parse()

	root := *dir
	if root == "" {
		if d, err := config.CompendiumDir(); err == nil {
			root = d
		}
	}

	c, stats, err := compendium.LoadDir(root)
	if err != nil {
		log.Fatalf("load: %v", err)
	}

	fmt.Printf("Compendium root: %q\n", root)
	fmt.Printf("Loaded %d source(s): %s\n\n", len(c.SourceNames()), strings.Join(c.SourceNames(), ", "))

	fmt.Println("Import report:")
	fmt.Printf("  %-16s %6s %8s %7s %10s %11s %13s\n", "SOURCE", "PAGES", "UNTITLED", "ALIASES", "X-LINKS", "BROKEN-LNK", "BROKEN-ALIAS")
	for _, s := range stats {
		fmt.Printf("  %-16s %6d %8d %7d %10d %11d %13d\n",
			s.Source, s.Pages, s.Untitled, s.Aliases, s.CrossLinks, s.BrokenLinks, s.BrokenAliases)
		if s.Untitled > 0 {
			fmt.Printf("    ! %d page(s) have no H1 — add a title so search can find them\n", s.Untitled)
		}
		if s.Aliases == 0 {
			fmt.Printf("    ! no aliases — add synonyms to corpus.json for the terms you type\n")
		}
		if s.BrokenAliases > 0 {
			fmt.Printf("    ! %d synonym(s) point at a missing page\n", s.BrokenAliases)
		}
	}

	fmt.Printf("\ndocs_query(%q)%s:\n", *query, sourceNote(*source))
	hits, total, err := c.Query(*query, *source, 5)
	if err != nil {
		log.Fatalf("query: %v", err)
	}
	fmt.Printf("  %d match(es)\n", total)
	for _, h := range hits {
		fmt.Printf("  [%d] %-8s %s  (%s)\n", h.Score, h.Tag, h.Title, h.ID)
	}
	if len(hits) == 0 {
		fmt.Println("  (no matches)")
		return
	}

	top := hits[0].ID
	fmt.Printf("\ndocs_read(%q):\n", top)
	view, ok := c.Read(top)
	if !ok {
		log.Fatalf("read: page %q not found", top)
	}
	b, _ := json.MarshalIndent(struct {
		ID        string                `json:"id"`
		Title     string                `json:"title"`
		Links     []compendium.Neighbor `json:"links,omitempty"`
		Backlinks []compendium.Neighbor `json:"backlinks,omitempty"`
		BodyHead  string                `json:"body_head"`
	}{
		ID: view.ID, Title: view.Title, Links: view.Links, Backlinks: view.Backlinks,
		BodyHead: head(view.Body, 320),
	}, "", "  ")
	fmt.Println(string(b))

	os.Exit(0)
}

func sourceNote(s string) string {
	if s == "" {
		return ""
	}
	return fmt.Sprintf(" in source %q", s)
}

func head(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
