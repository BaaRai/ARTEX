package db

import (
	"context"
	"time"
)

// CostRow is one lane x model line of the per-task cost ledger (onda 2.2).
// Lane is the llm_records.worker label that produced the calls; Priced is
// true only when every token bucket matched a priced profile, otherwise
// EstCostUSD stays 0 instead of guessing (a deleted or unpriced profile must
// read "unpriced", never a wrong number).
type CostRow struct {
	Lane         string  `json:"lane"`
	Model        string  `json:"model"`
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CacheRead    int64   `json:"cache_read"`
	CacheWrite   int64   `json:"cache_write"`
	Priced       bool    `json:"priced"`
	EstCostUSD   float64 `json:"est_cost_usd"`
}

// CostLedger groups a task's LLM records by lane x model and estimates cost
// in USD from the profile price columns (price per 1M tokens): each bucket is
// tokens/1e6 * price. since.IsZero() means full history. Profiles are joined
// by name through llm_records.profile_name, so a renamed/deleted profile or a
// profile missing any of the four prices demotes its group to unpriced.
func (d *DB) CostLedger(ctx context.Context, taskID string, since time.Time) ([]CostRow, error) {
	var sinceArg any
	if !since.IsZero() {
		sinceArg = since
	}
	rows, err := d.QueryContext(ctx, `
		SELECT COALESCE(lr.worker,''),
		       COALESCE(lr.model,''),
		       count(*)::int,
		       coalesce(sum(lr.input_tokens),0)::bigint,
		       coalesce(sum(lr.output_tokens),0)::bigint,
		       coalesce(sum(lr.cache_read),0)::bigint,
		       coalesce(sum(lr.cache_write),0)::bigint,
		       p.price_input_per_m IS NOT NULL AND p.price_output_per_m IS NOT NULL
		           AND p.price_cache_read_per_m IS NOT NULL AND p.price_cache_write_per_m IS NOT NULL,
		       p.price_input_per_m::double precision,
		       p.price_output_per_m::double precision,
		       p.price_cache_read_per_m::double precision,
		       p.price_cache_write_per_m::double precision
		FROM llm_records lr
		LEFT JOIN llm_profiles p ON p.name = lr.profile_name
		WHERE lr.task_id = $1
		  AND lr.ts >= COALESCE($2::timestamptz, '-infinity'::timestamptz)
		GROUP BY 1, 2, 8, 9, 10, 11, 12
		ORDER BY 1, 2`, taskID, sinceArg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []CostRow{}
	for rows.Next() {
		var (
			r          CostRow
			priced     bool
			pin, pout  *float64
			pread, pwr *float64
		)
		if err := rows.Scan(&r.Lane, &r.Model, &r.Calls, &r.InputTokens, &r.OutputTokens,
			&r.CacheRead, &r.CacheWrite, &priced, &pin, &pout, &pread, &pwr); err != nil {
			return nil, err
		}
		if priced && pin != nil && pout != nil && pread != nil && pwr != nil {
			r.Priced = true
			r.EstCostUSD = float64(r.InputTokens)/1e6*(*pin) +
				float64(r.OutputTokens)/1e6*(*pout) +
				float64(r.CacheRead)/1e6*(*pread) +
				float64(r.CacheWrite)/1e6*(*pwr)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
