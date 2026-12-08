package server

import (
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	defaultSearchLimit  = 8
	maxSearchLimit      = 30
	maxSearchQueryBytes = 256
	maxSearchQueryRunes = 64
	maxSearchTokens     = 6
	maxFuzzyTextRunes   = 256
	maxSubsequenceScore = 600

	searchRateLimitMax     = 60
	searchRateLimitWindow  = 10 * time.Second
	searchRateLimitSweep   = time.Minute
	searchRateLimitEntries = 10000
)

type searchRateBucket struct {
	count       int
	windowStart time.Time
	lastSeen    time.Time
}

// searchLimiter enforces a fixed-window per-IP rate limit on GET /api/search.
// Its zero value is ready to use.
type searchLimiter struct {
	mu        sync.Mutex
	now       func() time.Time
	limit     int
	window    time.Duration
	entries   map[string]*searchRateBucket
	lastSweep time.Time
}

func (l *searchLimiter) allow(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	nowFn := l.now
	if nowFn == nil {
		nowFn = time.Now
	}
	limit := l.limit
	if limit <= 0 {
		limit = searchRateLimitMax
	}
	window := l.window
	if window <= 0 {
		window = searchRateLimitWindow
	}
	now := nowFn()

	if l.entries == nil {
		l.entries = make(map[string]*searchRateBucket)
		l.lastSweep = now
	}
	if now.Sub(l.lastSweep) >= searchRateLimitSweep {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) >= searchRateLimitSweep {
				delete(l.entries, k)
			}
		}
		l.lastSweep = now
	}

	b := l.entries[ip]
	if b == nil {
		if len(l.entries) >= searchRateLimitEntries {
			// Evict the oldest bucket when full.
			var oldestKey string
			var oldestTime time.Time
			for k, v := range l.entries {
				if oldestKey == "" || v.lastSeen.Before(oldestTime) {
					oldestKey, oldestTime = k, v.lastSeen
				}
			}
			if oldestKey != "" {
				delete(l.entries, oldestKey)
			}
		}
		b = &searchRateBucket{windowStart: now}
		l.entries[ip] = b
	}
	b.lastSeen = now

	if now.Sub(b.windowStart) >= window {
		b.count = 0
		b.windowStart = now
	}
	if b.count >= limit {
		wait := window - now.Sub(b.windowStart)
		if wait <= 0 {
			return time.Second
		}
		return wait
	}
	b.count++
	return 0
}

type taskSearchHit struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

// GET /api/search?q=<query>&limit=<n> — bounded global search across tasks and
// workers for the command palette.
func (s *Server) globalSearch(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r, s.trustedProxies)
	if wait := s.searchLimit.allow(ip); wait > 0 {
		secs := max(1, int((wait+time.Second-1)/time.Second))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, http.StatusTooManyRequests, "search rate limit exceeded")
		return
	}

	rawQ := r.URL.Query().Get("q")
	if len(rawQ) > maxSearchQueryBytes {
		writeErr(w, http.StatusBadRequest, "search query too long")
		return
	}
	q := strings.TrimSpace(truncateRunes(rawQ, maxSearchQueryRunes))
	if q == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"query":    "",
			"tasks":    []taskSearchHit{},
			"workers":  []db.WorkerSearchHit{},
			"files":    []fileSearchHit{},
			"indexing": false,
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
	workersErr := false
	if s.searchWorkersFn != nil {
		hits, err := s.searchWorkersFn(r.Context(), q, limit)
		if err != nil {
			if r.Context().Err() == nil {
				log.Printf("search: workers query failed: %v", err)
				workersErr = true
			}
		} else {
			workers = hits
		}
	} else if s.m != nil {
		if pg := s.m.PG(); pg != nil {
			hits, err := pg.SearchWorkers(r.Context(), q, limit)
			if err != nil {
				if r.Context().Err() == nil {
					log.Printf("search: workers query failed: %v", err)
					workersErr = true
				}
			} else {
				workers = hits
			}
		}
	}
	if workers == nil {
		workers = []db.WorkerSearchHit{}
	}

	files, indexing := s.wsSearch(r.Context(), q, dirLimit, fileLimit)
	if files == nil {
		files = []fileSearchHit{}
	}

	resp := map[string]any{
		"query":    q,
		"tasks":    tasks,
		"workers":  workers,
		"files":    files,
		"indexing": indexing,
	}
	if workersErr {
		resp["workers_error"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// fuzzyScore scores how well query matches text (case-insensitive) with strict
// length bounds on both query and candidate text.
func fuzzyScore(query, text string) (int, bool) {
	q := strings.ToLower(strings.TrimSpace(truncateRunes(query, maxSearchQueryRunes)))
	if q == "" || text == "" {
		return 0, false
	}
	parts := strings.Fields(q)
	if len(parts) > maxSearchTokens {
		parts = parts[:maxSearchTokens]
	}
	t := strings.ToLower(truncateRunes(text, maxFuzzyTextRunes))
	return fuzzyScoreLower(q, []rune(q), parts, t, 0)
}

// fuzzyScoreLower scores a pre-lowercased query against a pre-lowercased text.
// When minScore >= maxSubsequenceScore, the subsequence fallback is skipped.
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
	if q[0] < 0x80 && strings.IndexByte(t, q[0]) < 0 {
		return 0, false
	}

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
	if len(qRunes) >= 3 && span > len(qRunes)*4+8 {
		return 0, false
	}
	return min(300+score-min(span-len(qRunes), 150), maxSubsequenceScore), true
}

func (s *Server) searchTasks(query string, limit int) []taskSearchHit {
	if s.m == nil {
		return []taskSearchHit{}
	}
	type scoredTask struct {
		hit   taskSearchHit
		score int
	}
	list := s.m.List()
	scored := make([]scoredTask, 0, min(len(list), limit))
	for _, t := range list {
		lifecycle := t.lifecycleSnapshot()
		s.m.mu.RLock()
		goal := t.Goal
		s.m.mu.RUnlock()
		status := s.resolvedTaskStatus(t)
		best := 0
		matched := false
		for _, field := range []string{t.ID, "#" + t.ID, lifecycle.Name, t.Description, goal, status} {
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
				Name:        lifecycle.Name,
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
