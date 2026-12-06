package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	defaultSearchLimit      = 8
	defaultDirSearchLimit   = 10
	defaultFileSearchLimit  = 12
	maxSearchLimit          = 30
	maxWorkspaceSearchVisit = 150000
	workspaceSearchBudget   = 750 * time.Millisecond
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

	files := s.wsSearch(r.Context(), q, dirLimit, fileLimit)
	if files == nil {
		files = []fileSearchHit{}
	}

	writeJSON(w, 200, map[string]any{
		"query":   q,
		"tasks":   tasks,
		"workers": workers,
		"files":   files,
	})
}

// fuzzyScore scores how well query matches text (case-insensitive).
// Supports exact, prefix, word-boundary substring, substring, multi-token, and
// ordered-subsequence fuzzy matching (e.g. "privat" -> "example_privat",
// "testprivat", "privatmann"; "prv" -> "privat"; "bilder17" -> "Bilder2017").
func fuzzyScore(query, text string) (int, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	t := strings.ToLower(text)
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
	if parts := strings.Fields(q); len(parts) > 1 {
		total := 0
		for _, p := range parts {
			sc, ok := fuzzyScore(p, t)
			if !ok {
				return 0, false
			}
			total += sc
		}
		return total/len(parts) - 40, true
	}

	// Ordered-subsequence fuzzy match with consecutive & boundary bonuses.
	qRunes := []rune(q)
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
	return 300 + score - min(span-len(qRunes), 150), true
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

// wsSearch performs a confined breadth-first fuzzy search of workspace folders
// and files matching query. Folders and files have separate result caps so
// child files never crowd out matching directories. Symlinks are never followed
// and platform-internal subtrees are skipped.
func (s *Server) wsSearch(ctx context.Context, query string, dirLimit, fileLimit int) []fileSearchHit {
	needle := strings.ToLower(strings.TrimSpace(query))
	if needle == "" || (dirLimit <= 0 && fileLimit <= 0) || s.m == nil || s.m.dir == "" {
		return nil
	}
	realRoot, err := resolveRealRoot(s.m.dir)
	if err != nil {
		return nil
	}
	root, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil
	}
	defer root.Close()

	type scoredFile struct {
		hit   fileSearchHit
		score int
	}

	matchPath := strings.Contains(needle, "/")
	deadline := time.Now().Add(workspaceSearchBudget)
	visited := 0
	queue := []string{"."}
	// Collect a wider pool before trimming so higher-scoring deep matches beat
	// weak fuzzy matches at shallower levels.
	dirCap := max(dirLimit*4, dirLimit)
	fileCap := max(fileLimit*4, fileLimit)
	dirHits := make([]scoredFile, 0, min(dirCap, 64))
	fileHits := make([]scoredFile, 0, min(fileCap, 64))

	for len(queue) > 0 && visited < maxWorkspaceSearchVisit {
		if len(dirHits) >= dirCap && len(fileHits) >= fileCap {
			break
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		cur := queue[0]
		queue = queue[1:]

		dir, err := root.Open(cur)
		if err != nil {
			continue
		}
		ents, err := dir.ReadDir(-1)
		_ = dir.Close()
		if err != nil {
			continue
		}

		for _, e := range ents {
			visited++
			if visited > maxWorkspaceSearchVisit {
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
			if cur != "." {
				rel = cur + "/" + name
			}
			abs := filepath.Join(realRoot, filepath.FromSlash(rel))
			if workspacePathDenied(realRoot, abs) {
				continue
			}

			if isDir {
				queue = append(queue, rel)
			}

			score, ok := fuzzyScore(needle, name)
			if !ok && matchPath {
				if ps, pok := fuzzyScore(needle, rel); pok {
					score = ps - 50
					ok = true
				}
			}
			if !ok {
				continue
			}

			if isDir {
				if len(dirHits) < dirCap {
					dirHits = append(dirHits, scoredFile{
						hit: fileSearchHit{
							Name: name,
							Path: rel,
							Dir:  true,
						},
						score: score,
					})
				}
			} else if len(fileHits) < fileCap {
				var size int64
				if info, err := e.Info(); err == nil {
					size = info.Size()
				}
				fileHits = append(fileHits, scoredFile{
					hit: fileSearchHit{
						Name: name,
						Path: rel,
						Dir:  false,
						Size: size,
					},
					score: score,
				})
			}
		}
	}

	sortScored := func(items []scoredFile, capLimit int) []fileSearchHit {
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].score != items[j].score {
				return items[i].score > items[j].score
			}
			return len(items[i].hit.Path) < len(items[j].hit.Path)
		})
		if len(items) > capLimit {
			items = items[:capLimit]
		}
		out := make([]fileSearchHit, len(items))
		for i, item := range items {
			out[i] = item.hit
		}
		return out
	}

	out := make([]fileSearchHit, 0, dirLimit+fileLimit)
	out = append(out, sortScored(dirHits, dirLimit)...)
	out = append(out, sortScored(fileHits, fileLimit)...)
	return out
}
