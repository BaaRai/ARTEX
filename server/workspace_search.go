package server

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	defaultDirSearchLimit           = 10
	defaultFileSearchLimit          = 12
	defaultWorkspaceIndexMaxEntries = 1_500_000
	defaultWorkspaceIndexMaxBytes   = 64 << 20 // 64 MiB hard RAM budget
	wsIndexChunkEntries             = 25_000
	wsIndexPartialDelay             = 120 * time.Millisecond
	wsIndexTTL                      = 60 * time.Second
	wsIndexBuildBudget              = 15 * time.Second
)

type fileSearchHit struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Dir  bool   `json:"dir"`
	Size int64  `json:"size"`
}

// wsSearchExcludedTopDirs are platform-internal/private top-level directories
// under s.m.dir that must never be indexed or exposed via global search.
var wsSearchExcludedTopDirs = map[string]bool{
	"archives":             true,
	"browser-profiles":     true,
	"drafts":               true,
	"egress-audit":         true,
	"evidence":             true,
	"exec-home":            true,
	"exec-scripts":         true,
	"noa":                  true,
	"sessions":             true,
	"spill":                true,
	"tasks":                true,
	"transcripts":          true,
	".delete-staging":      true,
	".exec-permissions-v1": true,
	".tools":               true,
}

// wsSearchSkipDirs are cache/dependency/internal directories skipped at any
// depth during workspace indexing.
var wsSearchSkipDirs = map[string]bool{
	"node_modules":         true,
	".git":                 true,
	".exec-permissions-v1": true,
	".delete-staging":      true,
}

func isWsSearchSkippedDir(normSeg string) bool {
	return wsSearchSkipDirs[normSeg] || strings.HasPrefix(normSeg, ".delete-staging-")
}

// isWsSearchExcludedRootFile reports whether a file directly under s.m.dir is
// a sensitive server/state file (e.g. legacy jwt.key, secret.key, dotfiles,
// SQLite databases, lock files) that must never be indexed.
func isWsSearchExcludedRootFile(normSeg string) bool {
	if strings.HasPrefix(normSeg, ".") {
		return true
	}
	for _, suffix := range []string{".key", ".pem", ".db", ".sqlite", ".sqlite3", ".wal", ".shm", ".lock"} {
		if strings.HasSuffix(normSeg, suffix) {
			return true
		}
	}
	return false
}

// wsIndexEntry is a compact pointer-free record for one workspace folder or
// file. Names are stored in immutable per-chunk string arenas so partial
// snapshots and final indexes share chunks with zero byte duplication.
type wsIndexEntry struct {
	parentIdx int32
	nameOff   uint32
	lowerOff  uint32
	nameLen   uint16
	lowerLen  uint16
	dir       bool
}

const wsIndexEntrySize = int64(unsafe.Sizeof(wsIndexEntry{}))

type wsIndexChunk struct {
	entries  []wsIndexEntry
	nameBuf  string
	lowerBuf string
}

type wsSearchIndex struct {
	root       string
	builtAt    time.Time
	dirs       []string
	chunks     []*wsIndexChunk
	totalBytes int64
}

func (idx *wsSearchIndex) rawName(ch *wsIndexChunk, e wsIndexEntry) string {
	return ch.nameBuf[e.nameOff : e.nameOff+uint32(e.nameLen)]
}

func (idx *wsSearchIndex) lowerName(ch *wsIndexChunk, e wsIndexEntry) string {
	return ch.lowerBuf[e.lowerOff : e.lowerOff+uint32(e.lowerLen)]
}

func (idx *wsSearchIndex) relPath(ch *wsIndexChunk, e wsIndexEntry) string {
	name := idx.rawName(ch, e)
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

	// Optional overrides for unit tests; zero uses the production defaults.
	maxEntries     int
	maxBytes       int64
	partialEntries int
	afterPartial   func() // test hook invoked after partial snapshot is published
}

func (c *wsSearchIndexCache) limits() (int, int64) {
	maxEntries := c.maxEntries
	if maxEntries <= 0 {
		maxEntries = defaultWorkspaceIndexMaxEntries
	}
	maxBytes := c.maxBytes
	if maxBytes <= 0 {
		maxBytes = defaultWorkspaceIndexMaxBytes
	}
	return maxEntries, maxBytes
}

// get returns the best available workspace index and reports whether a full
// background index build is still in progress. Background builds are bound to
// buildCtx (the server lifecycle context) so shutdown cancels them promptly.
func (c *wsSearchIndexCache) get(reqCtx, buildCtx context.Context, realRoot string) (*wsSearchIndex, bool) {
	c.mu.Lock()
	if c.idx != nil && c.idx.root == realRoot {
		cur := c.idx
		if time.Since(cur.builtAt) >= wsIndexTTL && !c.building {
			c.building = true
			go c.rebuild(buildCtx, realRoot, nil, nil)
		}
		c.mu.Unlock()
		return cur, false
	}

	if c.partial != nil && c.partial.root == realRoot {
		snap := c.partial
		c.mu.Unlock()
		return snap, true
	}

	if !c.building {
		c.building = true
		c.partialReady = make(chan struct{})
		c.ready = make(chan struct{})
		go c.rebuild(buildCtx, realRoot, c.partialReady, c.ready)
	}
	partialCh := c.partialReady
	readyCh := c.ready
	c.mu.Unlock()

	select {
	case <-readyCh:
	case <-partialCh:
	case <-reqCtx.Done():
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

func (c *wsSearchIndexCache) rebuild(buildCtx context.Context, realRoot string, partialDone, done chan struct{}) {
	maxEntries, maxBytes := c.limits()
	partialThreshold := c.partialEntries
	if partialThreshold <= 0 {
		partialThreshold = wsIndexChunkEntries
	}
	afterPartial := c.afterPartial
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
		if afterPartial != nil {
			afterPartial()
		}
	}

	built := buildWsSearchIndex(buildCtx, realRoot, maxEntries, maxBytes, partialThreshold, onPartial)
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

func buildWsSearchIndex(
	ctx context.Context,
	realRoot string,
	maxEntries int,
	maxBytes int64,
	partialThreshold int,
	onPartial func(*wsSearchIndex),
) *wsSearchIndex {
	if ctx == nil {
		ctx = context.Background()
	}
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
	var chunks []*wsIndexChunk
	var curEntries []wsIndexEntry
	var nameBuf, lowerBuf strings.Builder
	var totalEntries int
	var totalBytes int64

	sealChunk := func() {
		if len(curEntries) == 0 {
			return
		}
		chunks = append(chunks, &wsIndexChunk{
			entries:  curEntries,
			nameBuf:  nameBuf.String(),
			lowerBuf: lowerBuf.String(),
		})
		curEntries = nil
		nameBuf.Reset()
		lowerBuf.Reset()
	}

	publishPartial := func() {
		partialPublished = true
		sealChunk()
		if len(chunks) == 0 {
			return
		}
		// Share sealed chunks directly with zero duplication; only copy the
		// small header slices so appending later chunks/dirs never races.
		chunksCopy := make([]*wsIndexChunk, len(chunks))
		copy(chunksCopy, chunks)
		dirsCopy := make([]string, len(dirs))
		copy(dirsCopy, dirs)
		onPartial(&wsSearchIndex{
			root:       realRoot,
			builtAt:    time.Now(),
			dirs:       dirsCopy,
			chunks:     chunksCopy,
			totalBytes: totalBytes,
		})
	}

	for len(queue) > 0 && totalEntries < maxEntries && totalBytes < maxBytes {
		if ctx.Err() != nil {
			return nil
		}
		if totalEntries&0x3fff == 0 && time.Now().After(deadline) {
			break
		}
		if !partialPublished && totalEntries > 0 &&
			(len(curEntries) >= partialThreshold || (totalEntries&0x0fff == 0 && time.Since(started) >= wsIndexPartialDelay)) {
			publishPartial()
		}

		cur := queue[0]
		queue = queue[1:]

		var expectedInfo os.FileInfo
		if cur.rel != "." {
			info, ok := lstatNoIntermediateSymlinks(root, realRoot, cur.rel, true)
			if !ok {
				continue
			}
			expectedInfo = info
		}

		dir, err := root.Open(cur.rel)
		if err != nil {
			continue
		}
		if expectedInfo != nil {
			openInfo, statErr := dir.Stat()
			if statErr != nil || !os.SameFile(expectedInfo, openInfo) {
				_ = dir.Close()
				continue
			}
		}
		ents, err := dir.ReadDir(-1)
		_ = dir.Close()
		if err != nil {
			continue
		}

		for _, e := range ents {
			if totalEntries >= maxEntries || totalBytes >= maxBytes {
				break
			}
			// Never follow symlinks or index non-regular special files (FIFOs, sockets, devices).
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			isDir := e.IsDir()
			if !isDir && !e.Type().IsRegular() {
				continue
			}
			name := e.Name()
			lower := strings.ToLower(name)
			normSeg := strings.TrimRight(lower, ". ")
			if isDir {
				if cur.rel == "." && wsSearchExcludedTopDirs[normSeg] {
					continue
				}
				if isWsSearchSkippedDir(normSeg) {
					continue
				}
			} else if cur.rel == "." && isWsSearchExcludedRootFile(normSeg) {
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

			if len(name) > math.MaxUint16 || len(lower) > math.MaxUint16 {
				continue
			}
			entryBytes := wsIndexEntrySize + int64(len(name)) + int64(len(lower))
			if isDir {
				entryBytes += int64(len(rel)) + 16
			}
			if totalBytes+entryBytes > maxBytes {
				totalBytes = maxBytes
				break
			}
			if len(curEntries) >= wsIndexChunkEntries ||
				uint64(nameBuf.Len())+uint64(len(name)) > math.MaxUint32 ||
				uint64(lowerBuf.Len())+uint64(len(lower)) > math.MaxUint32 {
				sealChunk()
			}

			nameOff := uint32(nameBuf.Len())
			nameBuf.WriteString(name)
			lowerOff := uint32(lowerBuf.Len())
			lowerBuf.WriteString(lower)

			curEntries = append(curEntries, wsIndexEntry{
				parentIdx: cur.dirIdx,
				nameOff:   nameOff,
				lowerOff:  lowerOff,
				nameLen:   uint16(len(name)),
				lowerLen:  uint16(len(lower)),
				dir:       isDir,
			})
			totalEntries++
			totalBytes += entryBytes

			if isDir {
				nextIdx := int32(len(dirs))
				dirs = append(dirs, rel)
				queue = append(queue, queueItem{rel: rel, dirIdx: nextIdx})
			}
		}
	}

	if ctx.Err() != nil {
		return nil
	}
	sealChunk()
	return &wsSearchIndex{
		root:       realRoot,
		builtAt:    time.Now(),
		dirs:       dirs,
		chunks:     chunks,
		totalBytes: totalBytes,
	}
}

type wsScoredEntry struct {
	chunkIdx int
	entryIdx int
	order    int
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
	return a.order < b.order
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

// lstatNoIntermediateSymlinks verifies every path component of rel under root
// with Lstat so neither the final entry nor any intermediate directory swapped
// for an in-root symlink (e.g. pointing at ../traffic/_ca) within the cache
// TTL can be followed.
func lstatNoIntermediateSymlinks(root *os.Root, realRoot, rel string, wantDir bool) (os.FileInfo, bool) {
	if rel == "" || rel == "." {
		return nil, false
	}
	abs := filepath.Join(realRoot, filepath.FromSlash(rel))
	if workspacePathDenied(realRoot, abs) {
		return nil, false
	}
	segs := strings.Split(rel, "/")
	var cur string
	var info os.FileInfo
	for i, seg := range segs {
		if i == 0 {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, err := root.Lstat(cur)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 {
			return nil, false
		}
		if i < len(segs)-1 {
			if !fi.IsDir() {
				return nil, false
			}
		} else {
			info = fi
		}
	}
	if info == nil {
		return nil, false
	}
	if wantDir {
		if !info.IsDir() {
			return nil, false
		}
	} else if !info.Mode().IsRegular() {
		return nil, false
	}
	return info, true
}

// wsSearch performs a confined fuzzy search of workspace folders and files
// matching query using a cached, memory-bounded chunked index. Symlinks are
// never followed (verified again via root.Lstat on returned file hits) and
// platform-internal subtrees are excluded.
func (s *Server) wsSearch(ctx context.Context, query string, dirLimit, fileLimit int) ([]fileSearchHit, bool) {
	needle := strings.ToLower(strings.TrimSpace(truncateRunes(query, maxSearchQueryRunes)))
	if needle == "" || (dirLimit <= 0 && fileLimit <= 0) || s.m == nil || s.m.dir == "" {
		return nil, false
	}
	realRoot, err := resolveRealRoot(s.m.dir)
	if err != nil {
		return nil, false
	}

	buildCtx := s.ctx
	if buildCtx == nil {
		buildCtx = context.Background()
	}
	idx, indexing := s.wsSearchIdx.get(ctx, buildCtx, realRoot)
	if idx == nil {
		return nil, indexing
	}

	qRunes := []rune(needle)
	qParts := strings.Fields(needle)
	if len(qParts) > maxSearchTokens {
		qParts = qParts[:maxSearchTokens]
	}
	matchPath := strings.Contains(needle, "/")
	dirTop := newWsTopK(dirLimit)
	fileTop := newWsTopK(fileLimit)

	order := 0
	for ci, ch := range idx.chunks {
		for ei, e := range ch.entries {
			if order&0x7fff == 0 && ctx.Err() != nil {
				break
			}
			order++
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

			score, ok := fuzzyScoreLower(needle, qRunes, qParts, idx.lowerName(ch, e), floor)
			if !ok && matchPath {
				lowerRel := strings.ToLower(truncateRunes(idx.relPath(ch, e), maxFuzzyTextRunes))
				if ps, pok := fuzzyScoreLower(needle, qRunes, qParts, lowerRel, floor+50); pok {
					score = ps - 50
					ok = true
				}
			}
			if !ok {
				continue
			}

			cand := wsScoredEntry{
				chunkIdx: ci,
				entryIdx: ei,
				order:    order,
				score:    score,
				nameLen:  int(e.nameLen),
			}
			if e.dir {
				dirTop.push(cand)
			} else {
				fileTop.push(cand)
			}
		}
	}

	sort.Slice(dirTop.items, func(i, j int) bool {
		return wsEntryBetter(dirTop.items[i], dirTop.items[j])
	})
	sort.Slice(fileTop.items, func(i, j int) bool {
		return wsEntryBetter(fileTop.items[i], fileTop.items[j])
	})

	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, indexing
	}
	defer root.Close()

	out := make([]fileSearchHit, 0, len(dirTop.items)+len(fileTop.items))
	for _, item := range dirTop.items {
		ch := idx.chunks[item.chunkIdx]
		e := ch.entries[item.entryIdx]
		rel := idx.relPath(ch, e)
		if _, ok := lstatNoIntermediateSymlinks(root, realRoot, rel, true); !ok {
			continue
		}
		out = append(out, fileSearchHit{
			Name: idx.rawName(ch, e),
			Path: rel,
			Dir:  true,
		})
	}

	for _, item := range fileTop.items {
		ch := idx.chunks[item.chunkIdx]
		e := ch.entries[item.entryIdx]
		rel := idx.relPath(ch, e)
		info, ok := lstatNoIntermediateSymlinks(root, realRoot, rel, false)
		if !ok {
			continue
		}
		out = append(out, fileSearchHit{
			Name: idx.rawName(ch, e),
			Path: rel,
			Dir:  false,
			Size: info.Size(),
		})
	}
	return out, indexing
}
