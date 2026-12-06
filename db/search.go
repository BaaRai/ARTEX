package db

import (
	"context"
	"strings"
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

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// fuzzyLikePattern converts "privat" into "%p%r%i%v%a%t%" so Postgres ILIKE
// matches substrings (example_privat, testprivat, privatmann) as well as
// ordered fuzzy subsequences (e.g. "prv" -> "privat").
func fuzzyLikePattern(q string) string {
	var b strings.Builder
	b.WriteByte('%')
	count := 0
	for _, r := range q {
		if r == ' ' || r == '\t' {
			continue
		}
		if count >= 32 {
			break
		}
		b.WriteString(escapeLike(string(r)))
		b.WriteByte('%')
		count++
	}
	return b.String()
}

// SearchWorkers searches worker intents across all tasks by ID, title,
// objective, target, owner, state, or parent task name (substring + fuzzy).
func (d *DB) SearchWorkers(ctx context.Context, query string, limit int) ([]WorkerSearchHit, error) {
	q := strings.TrimSpace(query)
	if q == "" || limit <= 0 {
		return nil, nil
	}
	subPattern := "%" + escapeLike(q) + "%"
	fuzzyPattern := fuzzyLikePattern(q)
	rows, err := d.QueryContext(ctx, `
		SELECT
			n.id,
			t.id,
			COALESCE(NULLIF(t.name, ''), t.description, ''),
			COALESCE(NULLIF(n.payload->>'title', ''), NULLIF(n.payload->>'objective', ''), NULLIF(n.payload->>'target', ''), ''),
			n.state,
			COALESCE(n.owner, '')
		FROM exploration_nodes n
		JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE n.kind = 'intent'
		  AND (
			n.id::text ILIKE $1 ESCAPE '\'
			OR ('worker #' || n.id::text) ILIKE $1 ESCAPE '\'
			OR ('i' || n.id::text) ILIKE $1 ESCAPE '\'
			OR COALESCE(n.payload->>'title', '') ILIKE $2 ESCAPE '\'
			OR COALESCE(n.payload->>'objective', '') ILIKE $2 ESCAPE '\'
			OR COALESCE(n.payload->>'target', '') ILIKE $2 ESCAPE '\'
			OR COALESCE(n.owner, '') ILIKE $2 ESCAPE '\'
			OR n.state ILIKE $1 ESCAPE '\'
			OR COALESCE(t.name, '') ILIKE $2 ESCAPE '\'
		  )
		ORDER BY
			(
				n.id::text ILIKE $1 ESCAPE '\'
				OR COALESCE(n.payload->>'title', '') ILIKE $1 ESCAPE '\'
				OR COALESCE(n.payload->>'objective', '') ILIKE $1 ESCAPE '\'
				OR COALESCE(t.name, '') ILIKE $1 ESCAPE '\'
			) DESC,
			(n.state = 'running') DESC,
			n.id DESC
		LIMIT $3`, subPattern, fuzzyPattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]WorkerSearchHit, 0, limit)
	for rows.Next() {
		var h WorkerSearchHit
		if err := rows.Scan(&h.ID, &h.TaskID, &h.TaskName, &h.Title, &h.State, &h.Owner); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
