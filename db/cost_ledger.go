package db

import (
	"context"
	"time"
)

// CostRow is one lane x model line of the per-task cost ledger (onda 2.2).
// Lane is the llm_records.worker label that produced the calls; Priced is
// true only when every token bucket matched a priced profile, otherwise
// EstCostEur stays 0 instead of guessing (a deleted or unpriced profile must
// read "unpriced", never a wrong number). Profile prices are EUR per 1M
// tokens, so the estimate is in EUR.
type CostRow struct {
	Lane         string  `json:"lane"`
	Model        string  `json:"model"`
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CacheRead    int64   `json:"cache_read"`
	CacheWrite   int64   `json:"cache_write"`
	Priced       bool    `json:"priced"`
	EstCostEur   float64 `json:"est_cost_eur"`
}

// costPriceJoin prices one llm_records row (lr) as pr.pin/pout/pread/pwr
// (per 1M tokens), all NULL when unpriced. The profile that made the call
// (lr.profile_name) prices it. Only when the served model differs from the
// requested one (onda 21 D2) does a profile whose `model` is the served model
// win (ties: priority ASC, name ASC), falling back to the calling profile. A
// profile is priced only when all four prices are set and not all zero: the
// settings UI stores 0 for "not priced".
const costPriceJoin = `
		LEFT JOIN LATERAL (
			SELECT p.price_input_per_m::double precision AS pin, p.price_output_per_m::double precision AS pout,
			       p.price_cache_read_per_m::double precision AS pread, p.price_cache_write_per_m::double precision AS pwr
			FROM llm_profiles p
			WHERE (p.name = lr.profile_name
			       OR (NULLIF(lr.served_model,'') <> COALESCE(lr.model,'') AND p.model = lr.served_model))
			  AND p.price_input_per_m IS NOT NULL AND p.price_output_per_m IS NOT NULL
			  AND p.price_cache_read_per_m IS NOT NULL AND p.price_cache_write_per_m IS NOT NULL
			  AND (p.price_input_per_m, p.price_output_per_m, p.price_cache_read_per_m, p.price_cache_write_per_m) <> (0, 0, 0, 0)
			ORDER BY p.model IS NOT DISTINCT FROM NULLIF(lr.served_model,'') DESC, p.name = lr.profile_name DESC, p.priority ASC, p.name ASC
			LIMIT 1
		) pr ON true`

// costFreshInputSQL sums a group's fresh input (billed at the input price)
// with the dashboard's rule (freshInputSumSQL in llm_usage.go): input already
// includes both cache subsets, so each call is clamped at zero before summing
// and one call's excess cache cannot erase another call's fresh input.
const costFreshInputSQL = `sum(greatest(coalesce(lr.input_tokens,0)::bigint - coalesce(lr.cache_read,0) - coalesce(lr.cache_write,0), 0))::bigint`

// CostLedger groups a task's LLM records by lane x model and estimates cost
// in EUR from the profile price columns (EUR per 1M tokens): each bucket is
// tokens/1e6 * price. since.IsZero() means full history. The group label is
// the model that ANSWERED (served_model, else the requested model); the price
// follows costPriceJoin. A lane x model with any call lacking a priced profile
// reads "unpriced" at zero cost instead of guessing.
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
		       pr.pin, pr.pout, pr.pread, pr.pwr, `+costFreshInputSQL+`
		FROM llm_records lr`+costPriceJoin+`
		WHERE lr.task_id = $1
		  AND lr.ts >= COALESCE($2::timestamptz, '-infinity'::timestamptz)
		GROUP BY 1, 2, 8, 9, 10, 11
		ORDER BY 1, 2`, taskID, sinceArg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []CostRow{}
	for rows.Next() {
		var (
			r          CostRow
			pin, pout  *float64
			pread, pwr *float64
			fresh      int64
		)
		if err := rows.Scan(&r.Lane, &r.Model, &r.Calls, &r.InputTokens, &r.OutputTokens,
			&r.CacheRead, &r.CacheWrite, &pin, &pout, &pread, &pwr, &fresh); err != nil {
			return nil, err
		}
		if pin != nil && pout != nil && pread != nil && pwr != nil {
			r.Priced = true
			// Only the fresh share bills at the input price (costFreshInputSQL).
			r.EstCostEur = float64(fresh)/1e6*(*pin) +
				float64(r.OutputTokens)/1e6*(*pout) +
				float64(r.CacheRead)/1e6*(*pread) +
				float64(r.CacheWrite)/1e6*(*pwr)
		}
		// Profiles that price one lane x model differently are separate SQL
		// groups (adjacent, by the ORDER BY): fold them into one line, priced
		// only when every group was.
		if n := len(out); n > 0 && out[n-1].Lane == r.Lane && out[n-1].Model == r.Model {
			m := &out[n-1]
			m.Calls += r.Calls
			m.InputTokens += r.InputTokens
			m.OutputTokens += r.OutputTokens
			m.CacheRead += r.CacheRead
			m.CacheWrite += r.CacheWrite
			m.Priced = m.Priced && r.Priced
			m.EstCostEur += r.EstCostEur
			if !m.Priced {
				m.EstCostEur = 0
			}
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
