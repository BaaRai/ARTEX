package server

import (
	"context"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	defaultSearchLimit       = 8
	defaultDirSearchLimit    = 10
	defaultFileSearchLimit   = 12
	maxSearchLimit           = 30
	maxWorkspaceIndexEntries = 3_000_000
	wsIndexPartialEntries    = 80_000
	wsIndexPartialDelay      = 120 * time.Millisecond
	wsIndexTTL               = 60 * time.Second
	wsIndexBuildBudget       = 15 * time.Second
	maxSubsequenceScore      = 600
)

type taskSearchHit struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

type fileSearchHit struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
}

// GET /api/search?q=<query>&limit=<n> — global search across tasks, workers,
// and workspace folders/files for the command palette.
func (s *Server) globalSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeJSON(w, 200, map[string]any{
			"query":   "",
			"tasks":   []taskSearchHit{},
			"workers": []db.WorkerSearchHit{},
			"files":   []fileSearchHit{},
		})
		return
	}

	limit := defaultSearchLimit
	dirLimit := defaultDirSearchLimit
	fileLimit := defaultFileSearchLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > maxSearchLimit {
				n = maxSearchLimit
			}
			limit = n
			dirLimit = n
			fileLimit = n
		}
	}

	tasks := s.searchTasks(q, limit)

	var workers []db.WorkerSearchHit
	if pg := s.m.PG(); pg != nil {
		if hits, err := pg.SearchWorkers(r.Context(), q, limit); err == nil {
			workers = hits
		}
	}
	if workers == nil {
		workers = []db.WorkerSearchHit{}
	}

	files, indexing := s.wsSearch(r.Context(), q, dirLimit, fileLimit)
	if files == nil {
		files = []fileSearchHit{}
	}

	writeJSON(w, 200, map[string]any{
		"query":    q,
		"tasks":    tasks,
		"workers":  workers,
		"files":    files,
		"indexing": indexing,
	})
}

// fuzzyScore scores how well query matches text (case-insensitive).
// Supports exact, prefix, word-boundary substring, substring, multi-token, and
// ordered-subsequence fuzzy matching (e.g. "privat" -> "example_privat",
// "testprivat", "privatmann"; "prv" -> "privat"; "bilder17" -> "Bilder2017").
func fuzzyScore(query, text string) (int, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" || text == "" {
		return 0, false
	}
	return fuzzyScoreLower(q, []rune(q), strings.Fields(q), strings.ToLower(text), 0)
}

// fuzzyScoreLower scores a pre-lowercased query against a pre-lowercased text.
// When minScore >= maxSubsequenceScore, the expensive subsequence fallback is
// skipped because it can never beat already-collected substring/prefix matches.
func fuzzyScoreLower(q string, qRunes []rune, qParts []string, t string, minScore int) (int, bool) {
	if q == "" || t == "" {
		return 0, false
	}
	if t == q {
		return 1000, true
	}
	if strings.HasPrefix(t, q) {
		return 880 - min(len(t)-len(q), 100), true
	}
	if idx := strings.Index(t, q); idx >= 0 {
		// Word-boundary substring (e.g. example_privat, /privat) ranks above mid-word substring.
		prev := t[idx-1]
		if prev == '_' || prev == '-' || prev == '.' || prev == '/' || prev == ' ' {
			return 800 - min(idx, 100), true
		}
		return 720 - min(idx, 100), true
	}

	// Multi-token: every whitespace-separated term must match.
	if len(qParts) > 1 {
		total := 0
		for _, p := range qParts {
			sc, ok := fuzzyScoreLower(p, []rune(p), nil, t, 0)
			if !ok {
				return 0, false
			}
			total += sc
		}
		return total/len(qParts) - 40, true
	}

	if minScore >= maxSubsequenceScore {
		return 0, false
	}
	if len(q) > len(t) {
		return 0, false
	}
	// Fast ASCII first-byte rejection before rune decoding.
	if q[0] < 0x80 && strings.IndexByte(t, q[0]) < 0 {
		return 0, false
	}

	// Ordered-subsequence fuzzy match with consecutive & boundary bonuses.
	tRunes := []rune(t)
	if len(qRunes) > len(tRunes) {
		return 0, false
	}
	qi := 0
	score := 0
	consecutive := 0
	firstMatch := -1
	lastMatch := -1
	for ti, r := range tRunes {
		if qi < len(qRunes) && r == qRunes[qi] {
			if firstMatch == -1 {
				firstMatch = ti
			}
			lastMatch = ti
			consecutive++
			score += 12 + consecutive*6
			if ti == 0 {
				score += 20
			} else {
				prev := tRunes[ti-1]
				if prev == '_' || prev == '-' || prev == '.' || prev == '/' || prev == ' ' {
					score += 18
				}
			}
			qi++
		} else {
			consecutive = 0
		}
	}
	if qi != len(qRunes) {
		return 0, false
	}
	span := lastMatch - firstMatch + 1
	// Reject overly sparse matches on long strings when query is short.
	if len(qRunes) >= 3 && span > len(qRunes)*4+8 {
		return 0, false
	}
	return min(300+score-min(span-len(qRunes), 150), maxSubsequenceScore), true
}

func (s *Server) searchTasks(query string, limit int) []taskSearchHit {
	type scoredTask struct {
		hit   taskSearchHit
		score int
	}
	list := s.m.List()
	scored := make([]scoredTask, 0, min(len(list), limit))
	for _, t := range list {
		status := s.resolvedTaskStatus(t)
		best := 0
		matched := false
		for _, field := range []string{t.ID, "#" + t.ID, t.Name, t.Description, t.Goal, status} {
			if sc, ok := fuzzyScore(query, field); ok && (!matched || sc > best) {
				best = sc
				matched = true
			}
		}
		if !matched {
			continue
		}
		scored = append(scored, scoredTask{
			hit: taskSearchHit{
				ID:          t.ID,
				Name:        t.Name,
				Description: t.Description,
				Status:      status,
			},
			score: best,
		})
	}
	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		ri := scored[i].hit.Status == "running"
		rj := scored[j].hit.Status == "running"
		if ri != rj {
			return ri
		}
		return scored[i].hit.ID > scored[j].hit.ID
	})
	if len(scored) > limit {
		scored = scored[:limit]
	}
	hits := make([]taskSearchHit, len(scored))
	for i, st := range scored {
		hits[i] = st.hit
	}
	return hits
}

// wsSearchSkipDirs are internal cache/dependency directories skipped during
// recursive workspace search so deep user folders stay fast and reachable.
var wsSearchSkipDirs = map[string]bool{
	"node_modules":         true,
	".git":                 true,
	".exec-permissions-v1": true,
	".delete-staging":      true,
}

// wsIndexEntry is a compact pointer-free record for one workspace folder or
// file. Storing names in contiguous string arenas avoids per-file heap pointers
// and keeps memory and GC overhead minimal even on million-file workspaces.
type wsIndexEntry struct {
	parentIdx int32
	nameOff   uint32
	lowerOff  uint32
	nameLen   uint16
	lowerLen  uint16
	dir       bool
}

type wsSearchIndex struct {
	root     string
	builtAt  time.Time
	dirs     []string
	nameBuf  string
	lowerBuf string
	entries  []wsIndexEntry
}

func (idx *wsSearchIndex) rawName(e wsIndexEntry) string {
	return idx.nameBuf[e.nameOff : e.nameOff+uint32(e.nameLen)]
}

func (idx *wsSearchIndex) lowerName(e wsIndexEntry) string {
	return idx.lowerBuf[e.lowerOff : e.lowerOff+uint32(e.lowerLen)]
}

func (idx *wsSearchIndex) relPath(e wsIndexEntry) string {
	name := idx.rawName(e)
	if e.parentIdx < 0 {
		return name
	}
	return idx.dirs[e.parentIdx] + "/" + name
}

type wsSearchIndexCache struct {
	mu           sync.Mutex
	idx          *wsSearchIndex
	partial      *wsSearchIndex
	building     bool
	partialReady chan struct{}
	ready        chan struct{}
}

// get returns the best available workspace index and reports whether a full
// background index build is still in progress (so callers can render instant
// partial hits and refresh once the full scan completes).
func (c *wsSearchIndexCache) get(ctx context.Context, realRoot string) (*wsSearchIndex, bool) {
	c.mu.Lock()
	if c.idx != nil && c.idx.root == realRoot {
		cur := c.idx
		if time.Since(cur.builtAt) >= wsIndexTTL && !c.building {
			c.building = true
			go c.rebuild(realRoot, nil, nil)
		}
		c.mu.Unlock()
		return cur, false
	}

	if c.partial != nil && c.partial.root == realRoot {
		snap := c.partial
		c.mu.Unlock()
		return snap, true
	}

	// First build (or root changed): single-flight build detached from the
	// caller's request context so fast typing aborts do not restart indexing.
	// A fast partial snapshot is published after ~120ms / 80k entries so results
	// appear immediately while the full scan continues in the background.
	if !c.building {
		c.building = true
		c.partialReady = make(chan struct{})
		c.ready = make(chan struct{})
		go c.rebuild(realRoot, c.partialReady, c.ready)
	}
	partialCh := c.partialReady
	readyCh := c.ready
	c.mu.Unlock()

	select {
	case <-readyCh:
	case <-partialCh:
	case <-ctx.Done():
		return nil, false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.idx != nil && c.idx.root == realRoot {
		return c.idx, false
	}
	if c.partial != nil && c.partial.root == realRoot {
		return c.partial, true
	}
	return nil, false
}

func (c *wsSearchIndexCache) rebuild(realRoot string, partialDone, done chan struct{}) {
	partialClosed := false
	onPartial := func(snap *wsSearchIndex) {
		if partialDone == nil {
			return
		}
		c.mu.Lock()
		if c.idx == nil || c.idx.root != realRoot {
			c.partial = snap
		}
		if !partialClosed {
			close(partialDone)
			partialClosed = true
		}
		c.mu.Unlock()
	}

	built := buildWsSearchIndex(realRoot, onPartial)
	c.mu.Lock()
	if built != nil {
		c.idx = built
	}
	c.partial = nil
	c.building = false
	if partialDone != nil && !partialClosed {
		close(partialDone)
	}
	if done != nil {
		close(done)
	}
	c.mu.Unlock()
}

func buildWsSearchIndex(realRoot string, onPartial func(*wsSearchIndex)) *wsSearchIndex {
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil
	}
	defer root.Close()

	type queueItem struct {
		rel    string
		dirIdx int32
	}

	started := time.Now()
	deadline := started.Add(wsIndexBuildBudget)
	partialPublished := onPartial == nil
	queue := []queueItem{{rel: ".", dirIdx: -1}}
	var dirs []string
	var entries []wsIndexEntry
	var nameBuf, lowerBuf strings.Builder

	publishPartial := func() {
		partialPublished = true
		onPartial(&wsSearchIndex{
			root:     realRoot,
			builtAt:  time.Now(),
			dirs:     slices.Clone(dirs),
			nameBuf:  nameBuf.String(),
			lowerBuf: lowerBuf.String(),
			entries:  slices.Clone(entries),
		})
	}

	for len(queue) > 0 && len(entries) < maxWorkspaceIndexEntries {
		if len(entries)&0x3fff == 0 && time.Now().After(deadline) {
			break
		}
		if !partialPublished && len(entries) > 0 &&
			(len(entries) >= wsIndexPartialEntries || (len(entries)&0x0fff == 0 && time.Since(started) >= wsIndexPartialDelay)) {
			publishPartial()
		}
		cur := queue[0]
		queue = queue[1:]

		dir, err := root.Open(cur.rel)
		if err != nil {
			continue
		}
		ents, err := dir.ReadDir(-1)
		_ = dir.Close()
		if err != nil {
			continue
		}

		for _, e := range ents {
			if len(entries) >= maxWorkspaceIndexEntries {
				break
			}
			// Never follow symlinks or special files.
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			isDir := e.IsDir()
			if isDir && wsSearchSkipDirs[strings.ToLower(name)] {
				continue
			}
			rel := name
			if cur.rel != "." {
				rel = cur.rel + "/" + name
			}
			abs := filepath.Join(realRoot, filepath.FromSlash(rel))
			if workspacePathDenied(realRoot, abs) {
				continue
			}

			lower := strings.ToLower(name)
			if len(name) > math.MaxUint16 || len(lower) > math.MaxUint16 {
				continue
			}
			if uint64(nameBuf.Len())+uint64(len(name)) > math.MaxUint32 ||
				uint64(lowerBuf.Len())+uint64(len(lower)) > math.MaxUint32 {
				break
			}

			nameOff := uint32(nameBuf.Len())
			nameBuf.WriteString(name)
			lowerOff := uint32(lowerBuf.Len())
			lowerBuf.WriteString(lower)

			entries = append(entries, wsIndexEntry{
				parentIdx: cur.dirIdx,
				nameOff:   nameOff,
				lowerOff:  lowerOff,
				nameLen:   uint16(len(name)),
				lowerLen:  uint16(len(lower)),
				dir:       isDir,
			})

			if isDir {
				nextIdx := int32(len(dirs))
				dirs = append(dirs, rel)
				queue = append(queue, queueItem{rel: rel, dirIdx: nextIdx})
			}
		}
	}

	return &wsSearchIndex{
		root:     realRoot,
		builtAt:  time.Now(),
		dirs:     dirs,
		nameBuf:  nameBuf.String(),
		lowerBuf: lowerBuf.String(),
		entries:  entries,
	}
}

type wsScoredEntry struct {
	entryIdx int
	score    int
	nameLen  int
}

func wsEntryBetter(a, b wsScoredEntry) bool {
	if a.score != b.score {
		return a.score > b.score
	}
	if a.nameLen != b.nameLen {
		return a.nameLen < b.nameLen
	}
	return a.entryIdx < b.entryIdx
}

type wsTopK struct {
	limit    int
	items    []wsScoredEntry
	worstIdx int
}

func newWsTopK(limit int) wsTopK {
	if limit <= 0 {
		return wsTopK{}
	}
	return wsTopK{
		limit: limit,
		items: make([]wsScoredEntry, 0, limit),
	}
}

func (k *wsTopK) minScore() int {
	if k.limit <= 0 {
		return math.MaxInt
	}
	if len(k.items) < k.limit {
		return 0
	}
	return k.items[k.worstIdx].score
}

func (k *wsTopK) recomputeWorst() {
	w := 0
	for i := 1; i < len(k.items); i++ {
		if wsEntryBetter(k.items[w], k.items[i]) {
			w = i
		}
	}
	k.worstIdx = w
}

func (k *wsTopK) push(cand wsScoredEntry) {
	if k.limit <= 0 {
		return
	}
	if len(k.items) < k.limit {
		k.items = append(k.items, cand)
		if len(k.items) == k.limit {
			k.recomputeWorst()
		}
		return
	}
	if wsEntryBetter(cand, k.items[k.worstIdx]) {
		k.items[k.worstIdx] = cand
		k.recomputeWorst()
	}
}

// wsSearch performs a confined fuzzy search of workspace folders and files
// matching query using a cached in-memory arena index. Folders and files have
// separate top-K caps so weak fuzzy matches or child files never crowd out
// exact/prefix matches anywhere in the workspace. Symlinks are never followed
// and platform-internal subtrees are skipped.
func (s *Server) wsSearch(ctx context.Context, query string, dirLimit, fileLimit int) ([]fileSearchHit, bool) {
	needle := strings.ToLower(strings.TrimSpace(query))
	if needle == "" || (dirLimit <= 0 && fileLimit <= 0) || s.m == nil || s.m.dir == "" {
		return nil, false
	}
	realRoot, err := resolveRealRoot(s.m.dir)
	if err != nil {
		return nil, false
	}

	idx, indexing := s.wsSearchIdx.get(ctx, realRoot)
	if idx == nil {
		return nil, indexing
	}

	qRunes := []rune(needle)
	qParts := strings.Fields(needle)
	matchPath := strings.Contains(needle, "/")
	dirTop := newWsTopK(dirLimit)
	fileTop := newWsTopK(fileLimit)

	for i, e := range idx.entries {
		if i&0x7fff == 0 && ctx.Err() != nil {
			break
		}
		var floor int
		if e.dir {
			if dirLimit <= 0 {
				continue
			}
			floor = dirTop.minScore()
		} else {
			if fileLimit <= 0 {
				continue
			}
			floor = fileTop.minScore()
		}

		score, ok := fuzzyScoreLower(needle, qRunes, qParts, idx.lowerName(e), floor)
		if !ok && matchPath {
			lowerRel := strings.ToLower(idx.relPath(e))
			if ps, pok := fuzzyScoreLower(needle, qRunes, qParts, lowerRel, floor+50); pok {
				score = ps - 50
				ok = true
			}
		}
		if !ok {
			continue
		}

		cand := wsScoredEntry{entryIdx: i, score: score, nameLen: int(e.nameLen)}
		if e.dir {
			dirTop.push(cand)
		} else {
			fileTop.push(cand)
		}
	}

	sort.Slice(dirTop.items, func(i, j int) bool {
		return wsEntryBetter(dirTop.items[i], dirTop.items[j])
	})
	sort.Slice(fileTop.items, func(i, j int) bool {
		return wsEntryBetter(fileTop.items[i], fileTop.items[j])
	})

	out := make([]fileSearchHit, 0, len(dirTop.items)+len(fileTop.items))
	for _, item := range dirTop.items {
		e := idx.entries[item.entryIdx]
		out = append(out, fileSearchHit{
			Name: idx.rawName(e),
			Path: idx.relPath(e),
			Dir:  true,
		})
	}

	var root *os.Root
	if len(fileTop.items) > 0 {
		root, _ = os.OpenRoot(realRoot)
		if root != nil {
			defer root.Close()
		}
	}
	for _, item := range fileTop.items {
		e := idx.entries[item.entryIdx]
		rel := idx.relPath(e)
		var size int64
		if root != nil {
			if info, err := root.Stat(rel); err == nil {
				size = info.Size()
			}
		}
		out = append(out, fileSearchHit{
			Name: idx.rawName(e),
			Path: rel,
			Dir:  false,
			Size: size,
		})
	}
	return out, indexing
}
