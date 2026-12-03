package db

import (
	"context"
	"time"
)

// RefusalRecord is one refusal/content-filter LLM call from the llm_records
// corpus (onda 1.6). Category tells which cyber-classifier bucket fired
// ("cyber" pre-output ≈ free; "bio"/"frontier_llm"/"reasoning_extraction"
// bill at full rate); BurnedTokens is what the call cost in tokens
// (input + cache write) even though it produced no usable output.
type RefusalRecord struct {
	Ts           time.Time
	TaskID       string
	Model        string
	ProfileName  string
	StopReason   string
	Category     string
	BurnedTokens int64
}

// RecentRefusals lists refusal/content-filter calls recorded at or after
// since, newest first. Category resolution: structured stop_details->>'category'
// in the JSON response first, then a regexp fallback over the raw SSE stream
// (captures older than the structured field). The cheap position() pre-filter
// keeps the jsonb cast away from rows without a stop_reason marker, so
// malformed bodies never reach the cast.
func (d *DB) RecentRefusals(ctx context.Context, since time.Time) ([]RefusalRecord, error) {
	rows, err := d.QueryContext(ctx, `SELECT ts, COALESCE(task_id,''), COALESCE(model,''), COALESCE(profile_name,''),
		(response_body::jsonb)->>'stop_reason',
		COALESCE((response_body::jsonb)->'stop_details'->>'category',
		         (regexp_match(COALESCE(raw_response,''), '"category"\s*:\s*"([a-z_]+)"'))[1], ''),
		COALESCE(input_tokens,0)+COALESCE(cache_write,0)
	FROM llm_records
	WHERE position('"stop_reason"' in COALESCE(response_body,'')) > 0
	  AND (response_body::jsonb)->>'stop_reason' IN ('refusal','content_filter')
	  AND ts >= $1
	ORDER BY ts DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RefusalRecord
	for rows.Next() {
		var r RefusalRecord
		if err := rows.Scan(&r.Ts, &r.TaskID, &r.Model, &r.ProfileName, &r.StopReason, &r.Category, &r.BurnedTokens); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
