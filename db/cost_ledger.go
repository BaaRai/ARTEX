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
// tokens/1e6 * price. since.IsZero() means full history. Onda 21 D2
// (price-by-served): the group label AND the price come from the model that
// ANSWERED — a profile whose `model` matches llm_records.served_model wins
// (ties broken deterministically by priority ASC, name ASC); when no priced
// profile matches the served model, pricing falls back to the requested
// profile by name. A group with neither source fully priced reads "unpriced"
// at zero cost instead of guessing.
func (d *DB) CostLedger(ctx context.Context, taskID string, since time.Time) ([]CostRow, error) {
	var sinceArg any
	if !since.IsZero() {
		sinceArg = since
	}
	rows, err := d.QueryContext(ctx, `
		SELECT COALESCE(lr.worker,''),
		       COALESCE(NULLIF(lr.served_model,''), lr.model, ''),
		       count(*)::int,
		       coalesce(sum(lr.input_tokens),0)::bigint,
		       coalesce(sum(lr.output_tokens),0)::bigint,
		       coalesce(sum(lr.cache_read),0)::bigint,
		       coalesce(sum(lr.cache_write),0)::bigint,
		       (sp.pin IS NOT NULL AND sp.pout IS NOT NULL AND sp.pread IS NOT NULL AND sp.pwr IS NOT NULL)
		         OR (pn.price_input_per_m IS NOT NULL AND pn.price_output_per_m IS NOT NULL
		             AND pn.price_cache_read_per_m IS NOT NULL AND pn.price_cache_write_per_m IS NOT NULL),
		       coalesce(sp.pin,  pn.price_input_per_m)::double precision,
		       coalesce(sp.pout, pn.price_output_per_m)::double precision,
		       coalesce(sp.pread, pn.price_cache_read_per_m)::double precision,
		       coalesce(sp.pwr,  pn.price_cache_write_per_m)::double precision
		FROM llm_records lr
		LEFT JOIN LATERAL (
			SELECT p.price_input_per_m AS pin, p.price_output_per_m AS pout,
			       p.price_cache_read_per_m AS pread, p.price_cache_write_per_m AS pwr
			FROM llm_profiles p
			WHERE p.model = COALESCE(NULLIF(lr.served_model,''), lr.model)
			  AND p.price_input_per_m IS NOT NULL AND p.price_output_per_m IS NOT NULL
			  AND p.price_cache_read_per_m IS NOT NULL AND p.price_cache_write_per_m IS NOT NULL
			ORDER BY p.priority ASC, p.name ASC
			LIMIT 1
		) sp ON true
		LEFT JOIN llm_profiles pn ON pn.name = lr.profile_name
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
			// InputTokens already includes both cached subsets (Norma's input +
			// cache read + cache write), so only the fresh share bills at the
			// input price — same rule as applyCostEur.
			fresh := max(r.InputTokens-r.CacheRead-r.CacheWrite, 0)
			r.EstCostUSD = float64(fresh)/1e6*(*pin) +
				float64(r.OutputTokens)/1e6*(*pout) +
				float64(r.CacheRead)/1e6*(*pread) +
				float64(r.CacheWrite)/1e6*(*pwr)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
