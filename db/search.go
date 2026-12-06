package db

import (
	"context"
	"sort"
	"strconv"
	"strings"
)

const (
	// maxWorkerScanRows bounds the recent-intent index scan in SearchWorkers so
	// search latency and memory stay O(1) even on large exploration_nodes tables.
	maxWorkerScanRows    = 500
	maxWorkerSearchLimit = 30
	maxWorkerQueryRunes  = 64
	maxWorkerTextRunes   = 256
)

// WorkerSearchHit represents an intent/worker matched by global search.
type WorkerSearchHit struct {
	ID       int64  `json:"id"`
	TaskID   int64  `json:"task_id"`
	TaskName string `json:"task_name"`
	Title    string `json:"title"`
	State    string `json:"state"`
	Owner    string `json:"owner,omitempty"`
}

// parseWorkerIDQuery extracts a positive worker/intent ID from queries like
// "42", "#42", "i42", "worker #42", or "worker 42".
func parseWorkerIDQuery(q string) (int64, bool) {
	s := strings.ToLower(strings.TrimSpace(q))
	s = strings.TrimPrefix(s, "worker")
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "#")
	s = strings.TrimPrefix(s, "i")
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 19 {
		return 0, false
	}
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

func clipSearchRunes(s string, maxRunes int) string {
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

// workerMatchScore scores how well a pre-lowercased query matches text using
// exact, prefix, word-boundary substring, substring, and bounded ordered
// subsequence matching.
func workerMatchScore(q string, qRunes []rune, text string) (int, bool) {
	t := strings.ToLower(clipSearchRunes(text, maxWorkerTextRunes))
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
		if idx > 0 {
			prev := t[idx-1]
			if prev == '_' || prev == '-' || prev == '.' || prev == '/' || prev == ' ' {
				return 800 - min(idx, 100), true
			}
		}
		return 720 - min(idx, 100), true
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
	return min(300+score-min(span-len(qRunes), 150), 600), true
}

// SearchWorkers searches worker intents across tasks using either a direct
// primary-key lookup (for numeric/worker-ID queries) or a bounded scan of the
// most recent intents backed by idx_expnodes_intent_id, avoiding JSONB ILIKE
// sequential scans.
func (d *DB) SearchWorkers(ctx context.Context, query string, limit int) ([]WorkerSearchHit, error) {
	q := strings.ToLower(strings.TrimSpace(clipSearchRunes(query, maxWorkerQueryRunes)))
	if q == "" || limit <= 0 {
		return nil, nil
	}
	if limit > maxWorkerSearchLimit {
		limit = maxWorkerSearchLimit
	}

	// Fast O(log N) primary-key lookup when the user searches by worker ID.
	if id, ok := parseWorkerIDQuery(q); ok {
		var h WorkerSearchHit
		err := d.QueryRowContext(ctx, `
			SELECT
				n.id,
				t.id,
				COALESCE(NULLIF(t.name, ''), t.description, ''),
				COALESCE(NULLIF(n.payload->>'title', ''), NULLIF(n.payload->>'objective', ''), NULLIF(n.payload->>'target', ''), ''),
				n.state,
				COALESCE(n.owner, '')
			FROM exploration_nodes n
			JOIN tasks t ON t.exploration_id = n.exploration_id
			WHERE n.id = $1 AND n.kind = 'intent' AND n.state <> 'deleted' AND t.deleted_at IS NULL`, id).
			Scan(&h.ID, &h.TaskID, &h.TaskName, &h.Title, &h.State, &h.Owner)
		if err == nil {
			return []WorkerSearchHit{h}, nil
		}
		// Fall through to bounded recent scan if not found as an exact ID
		// (e.g. "42" could also be part of a title or target).
	}

	// Strictly bounded index scan via idx_expnodes_intent_id: never scans more
	// than maxWorkerScanRows rows and runs zero JSONB ILIKE predicates in SQL.
	rows, err := d.QueryContext(ctx, `
		WITH recent AS (
			SELECT id, exploration_id, payload, state, owner
			FROM exploration_nodes
			WHERE kind = 'intent' AND state <> 'deleted'
			ORDER BY id DESC
			LIMIT $1
		)
		SELECT
			n.id,
			t.id,
			COALESCE(NULLIF(t.name, ''), t.description, ''),
			COALESCE(NULLIF(n.payload->>'title', ''), NULLIF(n.payload->>'objective', ''), NULLIF(n.payload->>'target', ''), ''),
			COALESCE(n.payload->>'objective', ''),
			COALESCE(n.payload->>'target', ''),
			n.state,
			COALESCE(n.owner, '')
		FROM recent n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.deleted_at IS NULL`, maxWorkerScanRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type scoredHit struct {
		hit   WorkerSearchHit
		score int
	}

	qRunes := []rune(q)
	scored := make([]scoredHit, 0, limit)
	for rows.Next() {
		var h WorkerSearchHit
		var objective, target string
		if err := rows.Scan(&h.ID, &h.TaskID, &h.TaskName, &h.Title, &objective, &target, &h.State, &h.Owner); err != nil {
			return nil, err
		}
		idStr := strconv.FormatInt(h.ID, 10)
		best := 0
		matched := false
		for _, field := range []string{idStr, "i" + idStr, "worker #" + idStr, h.Title, objective, target, h.Owner, h.State, h.TaskName} {
			if sc, ok := workerMatchScore(q, qRunes, field); ok && (!matched || sc > best) {
				best = sc
				matched = true
			}
		}
		if matched {
			scored = append(scored, scoredHit{hit: h, score: best})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		ri := scored[i].hit.State == "running"
		rj := scored[j].hit.State == "running"
		if ri != rj {
			return ri
		}
		return scored[i].hit.ID > scored[j].hit.ID
	})
	if len(scored) > limit {
		scored = scored[:limit]
	}
	out := make([]WorkerSearchHit, len(scored))
	for i, s := range scored {
		out[i] = s.hit
	}
	return out, nil
}
