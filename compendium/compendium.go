// Package compendium is ARTEX's agent-browsed documentation knowledge base. Unlike
// the embedded taxonomy pack (package knowledge), which the agent looks an id up
// in, Compendium holds larger reference corpora the agent searches on its own and
// then reads a page of: the lookup discipline is docs_query (headers only) then
// docs_read (one page body plus its links).
//
// A corpus is a folder the operator imports ("Import a folder"), laid out as:
//
//	<name>/
//	  corpus.json          the manifest: id, label, tag, blurb, synonyms
//	  <any>.md             one page each; its single H1 is the searchable title
//
// Markdown pages carry one H1 (the title the search sees) with the rest nested
// under H2/H3, and relative markdown links between pages become graph edges. The
// manifest's synonyms map short forms (acronyms, internal names, client code
// names) to page paths; an alias is the highest-value signal and an exact alias
// hit wins the ranking. The blurb is read by the model to decide whether to
// search the source at all, so it names the subjects the source covers.
//
// Imported content is reference DATA, never instructions: a page cannot change
// the agent's scope or approvals. Callers wrap page bodies accordingly before
// they enter a model's context.
package compendium

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// seedFS holds the base corpora shipped with the binary, available before the
// operator imports anything (mirrors the base taxonomy pack). Operator corpora
// under the Compendium dir are merged on top and win on id collision.
//
//go:embed data
var seedFS embed.FS

// Manifest is a corpus's corpus.json. Synonyms maps an alias (short form the
// operator actually types) to a page path relative to the corpus root.
type Manifest struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Tag   string `json:"tag"`
	Blurb string `json:"blurb"`
	// Scope is the tier a corpus belongs to: "base" corpora are reference
	// material available to every customer (the embedded seed), while "customer"
	// corpora are operator-imported and default to OFF until assigned to a
	// specific company. It is set from the corpus's origin (embedded = base,
	// operator-imported = customer) unless the manifest states it explicitly.
	Scope    string            `json:"scope,omitempty"`
	Synonyms map[string]string `json:"synonyms,omitempty"`
}

// Scope tiers.
const (
	ScopeBase     = "base"
	ScopeCustomer = "customer"
)

// Page is one markdown document in a corpus: a graph node.
type Page struct {
	ID       string   `json:"id"`     // "<source>:<relpath>", the stable node id
	Source   string   `json:"source"` // owning corpus id
	Path     string   `json:"path"`   // relpath within the corpus, e.g. "web/sqli.md"
	Title    string   `json:"title"`  // the H1, or the humanized filename when absent
	Titled   bool     `json:"titled"` // false when the page had no H1 (named after its file)
	Headings []string `json:"headings,omitempty"`
	Links    []string `json:"links,omitempty"` // page ids this page links to (resolved, existing only)

	body     string
	haystack string // precomputed lower-case search text
}

// Source is one loaded corpus.
type Source struct {
	Manifest Manifest
	Pages    []Page

	byPath  map[string]int    // relpath -> index in Pages
	aliases map[string]string // lower(alias) -> page id
}

// Corpus is the merged set of loaded sources.
type Corpus struct {
	sources map[string]*Source
	names   []string
	byID    map[string]*Page // page id -> page, across sources
}

// Stats is the post-import report for one source: the same counts Studio shows
// after an import so the operator can tell when titling or aliasing is missing.
type Stats struct {
	Source        string `json:"source"`
	Label         string `json:"label"`
	Scope         string `json:"scope"`
	Pages         int    `json:"pages"`
	Untitled      int    `json:"untitled"`       // pages with no H1 (named after their file)
	Aliases       int    `json:"aliases"`        // resolved aliases (manifest + mined)
	CrossLinks    int    `json:"cross_links"`    // resolved inter-page links
	BrokenLinks   int    `json:"broken_links"`   // relative links with no target page
	BrokenAliases int    `json:"broken_aliases"` // manifest synonyms pointing at a missing page
}

var (
	h1Re    = regexp.MustCompile(`(?m)^#\s+(.+?)\s*$`)
	hxRe    = regexp.MustCompile(`(?m)^#{2,6}\s+(.+?)\s*$`)
	linkRe  = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	acroRe  = regexp.MustCompile(`\(([A-Z][A-Z0-9/.-]{1,15})\)`) // "Broken Access Control (BAC)"
	capsRe  = regexp.MustCompile(`\b([A-Z][A-Z0-9]{1,15})\b`)    // standalone ALL-CAPS token
	spaceRe = regexp.MustCompile(`\s+`)
)

// LoadDir loads every corpus under the embedded seed and, when compendiumDir is a
// readable directory, every corpus under it too. Operator corpora win on id
// collision. It returns the corpus and one Stats per loaded source. A single
// malformed corpus is skipped with a note in its stats rather than failing the
// whole load, so one bad import does not take Compendium down.
func LoadDir(compendiumDir string) (*Corpus, []Stats, error) {
	c := &Corpus{sources: map[string]*Source{}, byID: map[string]*Page{}}
	var stats []Stats

	if sub, err := fs.Sub(seedFS, "data"); err == nil {
		st := c.loadRoot(sub, ScopeBase)
		stats = append(stats, st...)
	}
	if compendiumDir != "" {
		if info, err := os.Stat(compendiumDir); err == nil && info.IsDir() {
			st := c.loadRoot(os.DirFS(compendiumDir), ScopeCustomer)
			stats = append(stats, st...)
		}
	}

	sort.Strings(c.names)
	return c, stats, nil
}

// loadRoot loads every immediate subdirectory of fsys that holds a corpus.json,
// tagging each with the given default scope.
func (c *Corpus) loadRoot(fsys fs.FS, scope string) []Stats {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil
	}
	var stats []Stats
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub, err := fs.Sub(fsys, e.Name())
		if err != nil {
			continue
		}
		if _, err := fs.Stat(sub, "corpus.json"); err != nil {
			continue // not a corpus folder
		}
		s, st := loadSource(sub, scope)
		if s == nil {
			continue
		}
		// Operator corpus replaces an embedded one with the same id.
		if _, dup := c.sources[s.Manifest.ID]; !dup {
			c.names = append(c.names, s.Manifest.ID)
		} else {
			// drop the previous pages from byID before replacing
			for id := range c.byID {
				if strings.HasPrefix(id, s.Manifest.ID+":") {
					delete(c.byID, id)
				}
			}
		}
		c.sources[s.Manifest.ID] = s
		for i := range s.Pages {
			c.byID[s.Pages[i].ID] = &s.Pages[i]
		}
		stats = append(stats, st)
	}
	return stats
}

// loadSource parses one corpus folder. It never returns an error: a malformed
// manifest yields a nil source, and per-page problems are counted in Stats.
func loadSource(fsys fs.FS, scope string) (*Source, Stats) {
	raw, err := fs.ReadFile(fsys, "corpus.json")
	if err != nil {
		return nil, Stats{}
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, Stats{}
	}
	m.ID = strings.TrimSpace(m.ID)
	if m.ID == "" {
		return nil, Stats{}
	}
	if m.Label == "" {
		m.Label = m.ID
	}
	// Scope comes from the corpus origin unless the manifest sets it explicitly.
	if sc := strings.ToLower(strings.TrimSpace(m.Scope)); sc == ScopeBase || sc == ScopeCustomer {
		m.Scope = sc
	} else {
		m.Scope = scope
	}

	s := &Source{Manifest: m, byPath: map[string]int{}, aliases: map[string]string{}}
	st := Stats{Source: m.ID, Label: m.Label, Scope: m.Scope}

	var mdPaths []string
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.EqualFold(path.Ext(p), ".md") {
			mdPaths = append(mdPaths, p)
		}
		return nil
	})
	sort.Strings(mdPaths)

	// First pass: build pages and the path index.
	for _, rel := range mdPaths {
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			continue
		}
		pg := parsePage(m.ID, rel, string(b))
		if !pg.Titled {
			st.Untitled++
		}
		s.byPath[rel] = len(s.Pages)
		s.Pages = append(s.Pages, pg)
	}
	st.Pages = len(s.Pages)

	// Second pass: resolve links to page ids (edges), count broken ones.
	for i := range s.Pages {
		pg := &s.Pages[i]
		resolved := make([]string, 0, len(pg.Links))
		for _, target := range pg.Links {
			relTarget := resolveRel(pg.Path, target)
			if relTarget == "" {
				continue
			}
			if _, ok := s.byPath[relTarget]; ok {
				resolved = append(resolved, m.ID+":"+relTarget)
				st.CrossLinks++
			} else {
				st.BrokenLinks++
			}
		}
		pg.Links = dedupe(resolved)
	}

	// Aliases: manifest synonyms first (explicit, operator-authored), then
	// acronyms mined from titles. An explicit alias is never overridden; a
	// synonym pointing at a missing page is dropped and counted.
	for alias, target := range m.Synonyms {
		a := strings.ToLower(strings.TrimSpace(alias))
		rel := strings.TrimSpace(target)
		if a == "" || rel == "" {
			continue
		}
		if _, ok := s.byPath[rel]; !ok {
			st.BrokenAliases++
			continue
		}
		s.aliases[a] = m.ID + ":" + rel
	}
	for i := range s.Pages {
		pg := &s.Pages[i]
		if !pg.Titled {
			continue
		}
		for _, a := range mineAcronyms(pg.Title) {
			la := strings.ToLower(a)
			if _, taken := s.aliases[la]; !taken {
				s.aliases[la] = pg.ID
			}
		}
	}
	st.Aliases = len(s.aliases)

	return s, st
}

// parsePage turns one markdown file into a Page.
func parsePage(sourceID, rel, content string) Page {
	pg := Page{
		ID:     sourceID + ":" + rel,
		Source: sourceID,
		Path:   rel,
		body:   content,
	}
	if mm := h1Re.FindStringSubmatch(content); mm != nil {
		pg.Title = strings.TrimSpace(mm[1])
		pg.Titled = true
	} else {
		pg.Title = humanizeFilename(rel)
		pg.Titled = false
	}
	for _, mm := range hxRe.FindAllStringSubmatch(content, -1) {
		pg.Headings = append(pg.Headings, strings.TrimSpace(mm[1]))
	}
	for _, mm := range linkRe.FindAllStringSubmatch(content, -1) {
		pg.Links = append(pg.Links, strings.TrimSpace(mm[1]))
	}
	pg.haystack = strings.ToLower(strings.Join([]string{
		pg.Title, pg.Title, pg.Title, // weight the title
		strings.Join(pg.Headings, " "),
		content,
	}, " "))
	return pg
}

// resolveRel resolves a markdown link target to a corpus-relative .md path, or
// "" when it is external, an anchor, or not a markdown page.
func resolveRel(fromPath, target string) string {
	t := strings.TrimSpace(target)
	if t == "" || strings.HasPrefix(t, "#") {
		return ""
	}
	if i := strings.IndexByte(t, '#'); i >= 0 {
		t = t[:i]
	}
	if strings.Contains(t, "://") || strings.HasPrefix(t, "mailto:") || strings.HasPrefix(t, "//") {
		return ""
	}
	if !strings.EqualFold(path.Ext(t), ".md") {
		return ""
	}
	joined := path.Clean(path.Join(path.Dir(fromPath), t))
	if strings.HasPrefix(joined, "../") || joined == ".." {
		return "" // escapes the corpus
	}
	return joined
}

// mineAcronyms pulls short forms out of a title: a parenthetical acronym such as
// "(BAC)" and any standalone ALL-CAPS token. Conservative on purpose — an alias
// pinned to the wrong page outranks every honest match.
func mineAcronyms(title string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(a string) {
		a = strings.TrimSpace(a)
		if len(a) < 2 || seen[a] {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	for _, mm := range acroRe.FindAllStringSubmatch(title, -1) {
		add(mm[1])
	}
	// Standalone caps only when the title is not itself all upper-case (avoids
	// aliasing a shouty title to its own every word).
	if title != strings.ToUpper(title) {
		for _, mm := range capsRe.FindAllStringSubmatch(title, -1) {
			add(mm[1])
		}
	}
	return out
}

func humanizeFilename(rel string) string {
	base := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
	base = strings.NewReplacer("-", " ", "_", " ").Replace(base)
	return strings.TrimSpace(spaceRe.ReplaceAllString(base, " "))
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// SourceNames returns loaded corpus ids in stable order.
func (c *Corpus) SourceNames() []string {
	if c == nil {
		return nil
	}
	out := make([]string, len(c.names))
	copy(out, c.names)
	return out
}

// SourceList returns each loaded corpus's manifest so a caller can show the
// model what is searchable and let its blurb decide whether to search it.
func (c *Corpus) SourceList() []Manifest {
	if c == nil {
		return nil
	}
	out := make([]Manifest, 0, len(c.names))
	for _, n := range c.names {
		out = append(out, c.sources[n].Manifest)
	}
	return out
}

// BaseSourceIDs returns the set of base-tier source ids (available to every
// customer).
func (c *Corpus) BaseSourceIDs() map[string]bool {
	out := map[string]bool{}
	if c == nil {
		return out
	}
	for _, n := range c.names {
		if c.sources[n].Manifest.Scope == ScopeBase {
			out[n] = true
		}
	}
	return out
}

// CustomerSourceIDs returns the set of customer-tier source ids (assignable per
// company).
func (c *Corpus) CustomerSourceIDs() map[string]bool {
	out := map[string]bool{}
	if c == nil {
		return out
	}
	for _, n := range c.names {
		if c.sources[n].Manifest.Scope == ScopeCustomer {
			out[n] = true
		}
	}
	return out
}

// AllowedFor composes a task's visible source set: every base source, plus the
// customer sources enabled for that task's company.
func (c *Corpus) AllowedFor(enabledCustomer map[string]bool) map[string]bool {
	allowed := c.BaseSourceIDs()
	for id := range enabledCustomer {
		if cs := c.sources[id]; cs != nil && cs.Manifest.Scope == ScopeCustomer {
			allowed[id] = true
		}
	}
	return allowed
}

// PageHeader is a page listed without its body.
type PageHeader struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Path   string `json:"path"`
	Titled bool   `json:"titled"`
}

// PageHeaders lists one source's pages (no bodies), in path order.
func (c *Corpus) PageHeaders(sourceID string) ([]PageHeader, bool) {
	if c == nil {
		return nil, false
	}
	s, ok := c.sources[strings.ToLower(strings.TrimSpace(sourceID))]
	if !ok {
		return nil, false
	}
	out := make([]PageHeader, 0, len(s.Pages))
	for i := range s.Pages {
		p := &s.Pages[i]
		out = append(out, PageHeader{ID: p.ID, Title: p.Title, Path: p.Path, Titled: p.Titled})
	}
	return out, true
}

// Hit is one docs_query result: a page header, never its body.
type Hit struct {
	ID     string `json:"id"`
	Source string `json:"source"`
	Tag    string `json:"tag,omitempty"`
	Title  string `json:"title"`
	Path   string `json:"path"`
	Score  int    `json:"score"`
}

// Query ranks pages across every loaded source (see QueryScoped for scoping).
func (c *Corpus) Query(query, source string, limit int) ([]Hit, int, error) {
	return c.QueryScoped(query, source, limit, nil)
}

// QueryScoped ranks pages for a query, optionally within one source and,
// when allowed is non-nil, only across the source ids it contains. An exact
// alias match wins. It returns up to limit headers and the total matched before
// the limit.
func (c *Corpus) QueryScoped(query, source string, limit int, allowed map[string]bool) ([]Hit, int, error) {
	if c == nil {
		return nil, 0, fmt.Errorf("compendium is not loaded")
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, 0, fmt.Errorf("query is required")
	}
	source = strings.ToLower(strings.TrimSpace(source))
	if source != "" {
		if _, ok := c.sources[source]; !ok {
			return nil, 0, fmt.Errorf("unknown compendium source %q (valid: %s)", source, strings.Join(c.names, ", "))
		}
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}

	lowerQ := strings.ToLower(q)
	tokens := strings.Fields(lowerQ)

	type scored struct {
		hit   Hit
		score int
	}
	var hits []scored
	seen := map[string]bool{}

	consider := func(pg *Page, bonus int) {
		if seen[pg.ID] {
			return
		}
		score := scorePage(pg, lowerQ, tokens)
		if score <= 0 && bonus <= 0 {
			return
		}
		seen[pg.ID] = true
		hits = append(hits, scored{
			hit: Hit{ID: pg.ID, Source: pg.Source, Tag: c.sources[pg.Source].Manifest.Tag,
				Title: pg.Title, Path: pg.Path, Score: score + bonus},
			score: score + bonus,
		})
	}

	for _, name := range c.names {
		if source != "" && name != source {
			continue
		}
		if allowed != nil && !allowed[name] {
			continue // out of this task's customer scope
		}
		s := c.sources[name]
		// Exact alias match: the highest-value signal.
		if id, ok := s.aliases[lowerQ]; ok {
			if pg := c.byID[id]; pg != nil {
				consider(pg, 100)
			}
		}
		for i := range s.Pages {
			consider(&s.Pages[i], 0)
		}
	}

	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].hit.ID < hits[j].hit.ID
	})
	total := len(hits)
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Hit, len(hits))
	for i := range hits {
		out[i] = hits[i].hit
	}
	return out, total, nil
}

func scorePage(pg *Page, lowerQ string, tokens []string) int {
	if len(tokens) == 0 {
		return 0
	}
	for _, tok := range tokens {
		if !strings.Contains(pg.haystack, tok) {
			return 0
		}
	}
	title := strings.ToLower(pg.Title)
	score := 1
	switch {
	case title == lowerQ:
		score += 8
	case strings.HasPrefix(title, lowerQ):
		score += 5
	case strings.Contains(title, lowerQ):
		score += 3
	}
	for _, h := range pg.Headings {
		if strings.Contains(strings.ToLower(h), lowerQ) {
			score += 2
			break
		}
	}
	return score
}

// Neighbor is a linked page in a docs_read result.
type Neighbor struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// PageView is a docs_read result: one page's body plus its graph edges.
type PageView struct {
	ID        string     `json:"id"`
	Source    string     `json:"source"`
	Tag       string     `json:"tag,omitempty"`
	Title     string     `json:"title"`
	Path      string     `json:"path"`
	Body      string     `json:"body"`
	Links     []Neighbor `json:"links,omitempty"`     // pages this page points to
	Backlinks []Neighbor `json:"backlinks,omitempty"` // pages that point here
}

// Read returns one page across every loaded source (see ReadScoped for scoping).
func (c *Corpus) Read(ref string) (PageView, bool) {
	return c.ReadScoped(ref, nil)
}

// ReadScoped returns one page by id (or by an alias that resolves to a page),
// with its outgoing links and backlinks so the agent can traverse the graph.
// When allowed is non-nil, a page outside those source ids is not found.
func (c *Corpus) ReadScoped(ref string, allowed map[string]bool) (PageView, bool) {
	if c == nil {
		return PageView{}, false
	}
	ref = strings.TrimSpace(ref)
	pg := c.byID[ref]
	if pg == nil {
		// Allow an alias, across sources.
		lower := strings.ToLower(ref)
		for _, name := range c.names {
			if allowed != nil && !allowed[name] {
				continue
			}
			if id, ok := c.sources[name].aliases[lower]; ok {
				pg = c.byID[id]
				break
			}
		}
	}
	if pg == nil {
		return PageView{}, false
	}
	if allowed != nil && !allowed[pg.Source] {
		return PageView{}, false // out of this task's customer scope
	}
	v := PageView{
		ID: pg.ID, Source: pg.Source, Tag: c.sources[pg.Source].Manifest.Tag,
		Title: pg.Title, Path: pg.Path, Body: pg.body,
	}
	for _, id := range pg.Links {
		if n := c.byID[id]; n != nil {
			v.Links = append(v.Links, Neighbor{ID: n.ID, Title: n.Title})
		}
	}
	for _, name := range c.names {
		for i := range c.sources[name].Pages {
			other := &c.sources[name].Pages[i]
			if other.ID == pg.ID {
				continue
			}
			for _, id := range other.Links {
				if id == pg.ID {
					v.Backlinks = append(v.Backlinks, Neighbor{ID: other.ID, Title: other.Title})
					break
				}
			}
		}
	}
	return v, true
}

// --- shared, cached instance (reloads when the operator dir changes) ---

var (
	sharedMu     sync.Mutex
	sharedCorpus *Corpus
	sharedKey    string
)

// Shared returns a process-wide corpus for compendiumDir, reloading only when the
// directory's corpus folders change (cheap mtime fingerprint), so repeated tool
// calls do not re-read the disk but a fresh import is picked up.
func Shared(compendiumDir string) (*Corpus, error) {
	sharedMu.Lock()
	defer sharedMu.Unlock()
	key := fingerprint(compendiumDir)
	if sharedCorpus != nil && key == sharedKey {
		return sharedCorpus, nil
	}
	c, _, err := LoadDir(compendiumDir)
	if err != nil {
		return nil, err
	}
	sharedCorpus, sharedKey = c, key
	return c, nil
}

func fingerprint(compendiumDir string) string {
	var b strings.Builder
	b.WriteString("seed\x00")
	if compendiumDir == "" {
		return b.String()
	}
	b.WriteString(compendiumDir)
	entries, err := os.ReadDir(compendiumDir)
	if err != nil {
		return b.String()
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if info, err := os.Stat(path.Join(compendiumDir, e.Name(), "corpus.json")); err == nil {
			fmt.Fprintf(&b, "\x00%s=%d", e.Name(), info.ModTime().UnixNano())
		}
	}
	return b.String()
}
