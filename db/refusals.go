package db

import (
	"context"
	"time"
)

// RefusalRecord is one refusal/content-filter LLM call from the llm_records
// corpus (onda 1.6). Category tells which cyber-classifier bucket fired
// ("cyber" pre-output ≈ free; "bio"/"frontier_llm"/"reasoning_extraction"
// bill at full rate); BurnedTokens is what the call cost in tokens
// (input + cache write) even though it produced no usable output. Terminal
// (onda 3.2) marks the records whose llm status is 'refusal_terminal' — the
// ladder answered them by replaying their SECOND refusal (sticky flip), i.e.
// the escalation chain itself ran out; resolved refusals keep Terminal=false.
type RefusalRecord struct {
	Ts           time.Time
	TaskID       string
	Model        string
	ProfileName  string
	StopReason   string
	Category     string
	BurnedTokens int64
	Terminal     bool
}

// RefusalCategoryCount aggregates the corpus per category with the terminal
// split — the operator glance for "full-rate categories are a prompt bug".
type RefusalCategoryCount struct {
	Category     string `json:"category"`
	Total        int    `json:"total"`
	Terminal     int    `json:"terminal"`
	BurnedTokens int64  `json:"burned_tokens"`
}

// refusalCategorySQL resolves one record's category: structured
// stop_details->>'category' first, regexp fallback over the raw SSE stream
// second (captures older than the structured field). Shared verbatim by the
// corpus listing and the per-category aggregation so they cannot drift.
const refusalCategorySQL = `COALESCE((response_body::jsonb)->'stop_details'->>'category',
	         (regexp_match(COALESCE(raw_response,''), '"category"\s*:\s*"([a-z_]+)"'))[1], '')`

// refusalCorpusWhere is the cheap position() pre-filter (keeps the jsonb cast
// away from rows without a stop_reason marker) plus the terminal-status split.
const refusalCorpusWhere = `position('"stop_reason"' in COALESCE(response_body,'')) > 0
	  AND (response_body::jsonb)->>'stop_reason' IN ('refusal','content_filter')`

// RecentRefusals lists refusal/content-filter calls recorded at or after
// since, newest first. See refusalCategorySQL for the category resolution and
// RefusalRecord.Terminal for the second-refusal split.
func (d *DB) RecentRefusals(ctx context.Context, since time.Time) ([]RefusalRecord, error) {
	rows, err := d.QueryContext(ctx, `SELECT ts, COALESCE(task_id,''), COALESCE(model,''), COALESCE(profile_name,''),
		(response_body::jsonb)->>'stop_reason',
		`+refusalCategorySQL+`,
		COALESCE(input_tokens,0)+COALESCE(cache_write,0),
		COALESCE(status,'')
	FROM llm_records
	WHERE `+refusalCorpusWhere+`
	  AND ts >= $1
	ORDER BY ts DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RefusalRecord
	for rows.Next() {
		var r RefusalRecord
		var status string
		if err := rows.Scan(&r.Ts, &r.TaskID, &r.Model, &r.ProfileName, &r.StopReason, &r.Category, &r.BurnedTokens, &status); err != nil {
			return nil, err
		}
		r.Terminal = status == "refusal_terminal"
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RefusalCategoryCounts summarizes the corpus (same filter as RecentRefusals)
// per category: total calls, how many ended TERMINAL, and burned tokens —
// ordered by volume. Zero rows = empty slice, never nil-poisoned JSON.
func (d *DB) RefusalCategoryCounts(ctx context.Context, since time.Time) ([]RefusalCategoryCount, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+refusalCategorySQL+`,
		COUNT(*),
		COUNT(*) FILTER (WHERE status='refusal_terminal'),
		COALESCE(SUM(input_tokens + cache_write),0)
	FROM llm_records
	WHERE `+refusalCorpusWhere+`
	  AND ts >= $1
	GROUP BY 1
	ORDER BY COUNT(*) DESC, 1`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []RefusalCategoryCount{}
	for rows.Next() {
		var c RefusalCategoryCount
		if err := rows.Scan(&c.Category, &c.Total, &c.Terminal, &c.BurnedTokens); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
