package llmbench

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// DBQueryFilter narrows Postgres telemetry queries over ARTEX's llm_usage and
// llm_records tables.
type DBQueryFilter struct {
	TaskID      string
	Model       string
	ProfileName string
	Since       time.Time
	Limit       int
}

// LoadSamplesFromPostgres reads neutral LLM engineering telemetry from ARTEX's
// Postgres database:
//   - llm_usage (db/llm_usage.go): always-on token accounting and latency ledger
//   - llm_records (0001_llm_records.sql): optional wire response bodies & error text
//     for Phase 3 tool-call format/parse-error inspection and overflow detection.
//
// When llm_records has rows matching the filter, their raw_response/response_body
// and error columns are attached to the matching samples (ordered by timestamp).
// When llm_records is empty or absent, token/latency metrics still load cleanly
// from llm_usage.
func LoadSamplesFromPostgres(ctx context.Context, dsn string, f DBQueryFilter) ([]Sample, error) {
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	defer conn.Close()

	if err := conn.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return LoadSamplesFromSQL(ctx, conn, f)
}

// LoadSamplesFromSQL is the testable entry point operating on any *sql.DB
// exposing ARTEX's llm_usage and (optionally) llm_records tables.
func LoadSamplesFromSQL(ctx context.Context, conn *sql.DB, f DBQueryFilter) ([]Sample, error) {
	where, args := buildWhere(f)
	limitClause := ""
	if f.Limit > 0 {
		limitClause = fmt.Sprintf(" LIMIT %d", f.Limit)
	}

	usageQuery := `SELECT ts, COALESCE(task_id,''), COALESCE(worker,''), COALESCE(model,''), COALESCE(profile_name,''),
       COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0),
       COALESCE(cache_read,0), COALESCE(cache_write,0), COALESCE(status,'ok')
FROM llm_usage` + where + ` ORDER BY ts ASC, id ASC` + limitClause

	rows, err := conn.QueryContext(ctx, usageQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("query llm_usage: %w", err)
	}
	defer rows.Close()

	var samples []Sample
	for rows.Next() {
		var ts time.Time
		var u db.LLMUsage
		if err := rows.Scan(
			&ts, &u.TaskID, &u.Worker, &u.Model, &u.ProfileName,
			&u.LatencyMs, &u.InputTokens, &u.OutputTokens,
			&u.CacheRead, &u.CacheWrite, &u.Status,
		); err != nil {
			return nil, fmt.Errorf("scan llm_usage: %w", err)
		}
		s := SampleFromLLMUsage(u)
		s.Timestamp = ts.UTC()
		samples = append(samples, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate llm_usage: %w", err)
	}

	// Best-effort enrichment from llm_records for wire tool-call parsing and
	// explicit overflow error strings. If llm_records does not exist or has no
	// rows, we still return the llm_usage samples.
	recQuery := `SELECT ts, COALESCE(task_id,''), COALESCE(worker,''), COALESCE(model,''), COALESCE(profile_name,''),
       COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0),
       COALESCE(cache_read,0), COALESCE(cache_write,0), COALESCE(status,'ok'),
       COALESCE(error,''), COALESCE(NULLIF(raw_response,''), COALESCE(response_body,''))
FROM llm_records` + where + ` ORDER BY ts ASC, id ASC` + limitClause

	recRows, err := conn.QueryContext(ctx, recQuery, args...)
	if err != nil {
		// llm_records is an opt-in debug table; ignore if absent.
		return samples, nil
	}
	defer recRows.Close()

	type recExtra struct {
		sample Sample
	}
	var extras []recExtra
	for recRows.Next() {
		var ts time.Time
		var u db.LLMUsage
		var errText, rawResp string
		if err := recRows.Scan(
			&ts, &u.TaskID, &u.Worker, &u.Model, &u.ProfileName,
			&u.LatencyMs, &u.InputTokens, &u.OutputTokens,
			&u.CacheRead, &u.CacheWrite, &u.Status,
			&errText, &rawResp,
		); err != nil {
			return samples, nil
		}
		s := SampleFromLLMUsage(u)
		s.Timestamp = ts.UTC()
		s.ErrorText = errText
		s.RawResponse = rawResp
		extras = append(extras, recExtra{sample: s})
	}

	if len(samples) == 0 && len(extras) > 0 {
		for _, e := range extras {
			samples = append(samples, e.sample)
		}
		return samples, nil
	}

	// Attach raw_response and error_text to matching llm_usage rows by
	// (task_id, worker, model, input_tokens, output_tokens) in order.
	used := make([]bool, len(extras))
	for i := range samples {
		for j, e := range extras {
			if used[j] {
				continue
			}
			if samples[i].TaskID == e.sample.TaskID &&
				samples[i].Model == e.sample.Model &&
				samples[i].InputTokens == e.sample.InputTokens &&
				samples[i].OutputTokens == e.sample.OutputTokens {
				samples[i].ErrorText = e.sample.ErrorText
				samples[i].RawResponse = e.sample.RawResponse
				used[j] = true
				break
			}
		}
	}
	return samples, nil
}

func buildWhere(f DBQueryFilter) (string, []any) {
	var clauses []string
	var args []any
	add := func(col string, op string, val any) {
		args = append(args, val)
		clauses = append(clauses, fmt.Sprintf("%s %s $%d", col, op, len(args)))
	}
	if f.TaskID != "" {
		add("task_id", "=", f.TaskID)
	}
	if f.Model != "" {
		add("model", "=", f.Model)
	}
	if f.ProfileName != "" {
		add("profile_name", "=", f.ProfileName)
	}
	if !f.Since.IsZero() {
		add("ts", ">=", f.Since.UTC())
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}
