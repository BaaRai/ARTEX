package server

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// GET /api/metrics — the minimum honest exposition of audit A6 (onda 17):
// hand-written prometheus-text, zero new dependencies (client_golang is not in
// go.mod and a scraper container does not exist yet — ADR-004 declares that
// the consumers until one does are curl/OPS). Every family is a pure
// aggregation of a query that already existed; nothing here counts something
// the process does not already know.
//
// Degradation policy: the database is the primary source — without it the
// endpoint answers 503 like every other DB-backed handler. A single failing
// query skips ITS family (logged as [metrics]) instead of voiding the scrape:
// partial truth beats no truth, and the skip is never silent — that includes
// the store errors inside the task-scoped families, which used to be dropped
// on the floor and answer with an invented zero (code audit 08/12, M3).
//
// Cost semantics — the contract of db/cost_ledger.go honoured here (audit
// 08/12, M1/M2): lane×model rows are MERGED across price profiles into one
// label set (a strict parser rejects duplicate labels), tokens sum, and
// artex_llm_est_cost_usd sums only the priced rows. artex_llm_priced
// {task,lane,model} 0|1 says whether that cost sample is the whole truth:
// 0 means some profile was deleted/unpriced and the number below is a lower
// bound — never "free".
//
// Deliberate cuts, recorded so nobody "discovers" them later:
//   - the cost ledger exposes calls, input/output tokens and estimated USD per
//     lane×model; the cache_read/cache_write buckets stay in /api/cost-ledger
//     (they double the series for a number the USD estimate already prices);
//   - task sizes come from pg_total_relation_size over exactly the retention
//     tables (server/retention.go) — A2's "measure the DB after a cycle" loop
//     gets a permanent home instead of a one-off psql;
//   - the refusals window lives in the FAMILY NAME (_24h): changing it would
//     rename the family — accepted while the window is a constant (audit C4).

// metricsRetentionTables mirrors the pruned sources of Retention.PruneOnce.
var metricsRetentionTables = []string{
	"llm_records", "intercept_pending", "activity",
	"conversation_activities", "decision_ledger", "side_question_sessions",
}

// promEsc escapes a label value for prometheus-text (backslash, quote, newline).
func promEsc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// lid quotes an escaped label value — the single idiom for every label here
// (audit 08/12, C2: %q and promEsc used to coexist; both were valid text and
// the mix read as an accident rather than a choice).
func lid(v string) string { return `"` + promEsc(v) + `"` }

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	ctx := r.Context()
	var b strings.Builder

	emit := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	// Identity.
	emit("# HELP artex_build_info Identity of this panel build.\n")
	emit("# TYPE artex_build_info gauge\n")
	emit("artex_build_info{version=%s} 1\n", lid(BuildVersion))

	// Database footprint of the retention-owned tables (audit A2 loop).
	emit("# HELP artex_db_table_bytes Total relation size of a retention-owned table.\n")
	emit("# TYPE artex_db_table_bytes gauge\n")
	rows, err := pg.QueryContext(ctx, `
SELECT relname, pg_total_relation_size(oid)::bigint
FROM pg_class WHERE relname = ANY($1::text[])`, metricsRetentionTables)
	if err != nil {
		log.Printf("[metrics] db_table_bytes skipped: %v", err)
	} else {
		for rows.Next() {
			var name string
			var size int64
			if err := rows.Scan(&name, &size); err != nil {
				log.Printf("[metrics] db_table_bytes scan: %v", err)
				break
			}
			emit("artex_db_table_bytes{table=%s} %d\n", lid(name), size)
		}
		if err := rows.Err(); err != nil {
			log.Printf("[metrics] db_table_bytes rows: %v", err)
		}
		rows.Close()
	}

	// Refusal corpus of the last 24h — the prompt-bug signal of onda 3.2,
	// same query as /api/refusals/stats with a fixed window.
	emit("# HELP artex_refusals_24h Total refusals per category in the last 24h.\n")
	emit("# TYPE artex_refusals_24h gauge\n")
	emit("# TYPE artex_refusals_24h_terminal gauge\n")
	emit("# TYPE artex_refusals_24h_burned_tokens gauge\n")
	cats, err := pg.RefusalCategoryCounts(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		log.Printf("[metrics] refusals skipped: %v", err)
	} else {
		for _, c := range cats {
			cat := lid(c.Category)
			emit("artex_refusals_24h{category=%s} %d\n", cat, c.Total)
			emit("artex_refusals_24h_terminal{category=%s} %d\n", cat, c.Terminal)
			emit("artex_refusals_24h_burned_tokens{category=%s} %d\n", cat, c.BurnedTokens)
		}
	}

	// Asset inventory by type (shared across tasks, same source as /api/stats).
	if assets := s.m.Assets(); assets != nil {
		emit("# HELP artex_assets Assets known per type.\n")
		emit("# TYPE artex_assets gauge\n")
		counts, err := assets.CountsByType()
		if err != nil {
			log.Printf("[metrics] assets skipped: %v", err)
		} else {
			for t, n := range counts {
				emit("artex_assets{type=%s} %d\n", lid(t), n)
			}
		}
	}

	// In-memory traffic flows, when the traffic store is wired.
	if tr := s.m.Traffic(); tr != nil {
		emit("# HELP artex_traffic_flows Flows held by the in-memory traffic store.\n")
		emit("# TYPE artex_traffic_flows gauge\n")
		c, terr := tr.Count()
		if terr != nil {
			log.Printf("[metrics] traffic_flows skipped: %v", terr)
		} else {
			emit("artex_traffic_flows %d\n", c)
		}
	}

	// Task-scoped families bind to the ACTIVE task (empty ?task like /api/stats).
	// With no active task they are simply absent — a gauge with no subject is
	// noise, not zero.
	task := s.m.ResolveTask("")
	if task != nil {
		tid := lid(task.ID)

		emit("# HELP artex_intercept_pending Pending intercept approvals of the active task, per agent.\n")
		emit("# TYPE artex_intercept_pending gauge\n")
		emit("# TYPE artex_intercept_pending_total gauge\n")
		sum, err := pg.TaskInterceptPendingSummary(ctx, task.ID)
		if err != nil {
			log.Printf("[metrics] intercept_pending skipped: %v", err)
		} else {
			for _, a := range sum.Agents {
				emit("artex_intercept_pending{task=%s,agent=%s} %d\n", tid, lid(a.AgentName), a.Count)
			}
			emit("artex_intercept_pending_total{task=%s} %d\n", tid, sum.Total)
		}

		// Per lane×model usage of the task, merged across price profiles —
		// the merge/priced semantics live in the file header.
		emit("# HELP artex_llm Per lane×model LLM usage of the active task (full history).\n")
		emit("# TYPE artex_llm_calls gauge\n")
		emit("# TYPE artex_llm_input_tokens gauge\n")
		emit("# TYPE artex_llm_output_tokens gauge\n")
		emit("# TYPE artex_llm_est_cost_usd gauge\n")
		emit("# TYPE artex_llm_priced gauge\n")
		ledger, err := pg.CostLedger(ctx, task.ID, time.Time{})
		if err != nil {
			log.Printf("[metrics] llm cost skipped: %v", err)
		} else {
			type llmAgg struct {
				calls        int64
				inputTokens  int64
				outputTokens int64
				estCostUSD   float64
				priced       bool
			}
			merged := map[string]*llmAgg{}
			var keys []string
			for _, row := range ledger {
				key := row.Lane + "\x00" + row.Model
				agg := merged[key]
				if agg == nil {
					agg = &llmAgg{priced: true}
					merged[key] = agg
					keys = append(keys, key)
				}
				agg.calls += int64(row.Calls)
				agg.inputTokens += row.InputTokens
				agg.outputTokens += row.OutputTokens
				if row.Priced {
					agg.estCostUSD += row.EstCostUSD
				} else {
					agg.priced = false
				}
			}
			slices.Sort(keys) // stable scrape-to-scrape diffs
			for _, key := range keys {
				lane, model, _ := strings.Cut(key, "\x00")
				labels := fmt.Sprintf("task=%s,lane=%s,model=%s", tid, lid(lane), lid(model))
				agg := merged[key]
				emit("artex_llm_calls{%s} %d\n", labels, agg.calls)
				emit("artex_llm_input_tokens{%s} %d\n", labels, agg.inputTokens)
				emit("artex_llm_output_tokens{%s} %d\n", labels, agg.outputTokens)
				emit("artex_llm_est_cost_usd{%s} %g\n", labels, agg.estCostUSD)
				pricedFlag := 0
				if agg.priced {
					pricedFlag = 1
				}
				emit("artex_llm_priced{%s} %d\n", labels, pricedFlag)
			}
		}

		if task.Store != nil {
			emit("# HELP artex_task_goals Goals of the active task (met vs total).\n")
			emit("# TYPE artex_task_intents_running gauge\n")
			emit("# TYPE artex_task_goals_met gauge\n")
			emit("# TYPE artex_task_goals_total gauge\n")
			intents, ierr := task.Store.ListByKind(db.KindIntent, 100000)
			if ierr != nil {
				log.Printf("[metrics] task_intents skipped: %v", ierr)
			} else {
				running := 0
				for _, in := range intents {
					if in.State == "running" {
						running++
					}
				}
				emit("artex_task_intents_running{task=%s} %d\n", tid, running)
			}
			goals, gerr := task.Store.ListByKind(db.KindGoal, 10000)
			if gerr != nil {
				log.Printf("[metrics] task_goals skipped: %v", gerr)
			} else {
				met := 0
				for _, g := range goals {
					if g.State == "met" {
						met++
					}
				}
				emit("artex_task_goals_met{task=%s} %d\n", tid, met)
				emit("artex_task_goals_total{task=%s} %d\n", tid, len(goals))
			}
		}

		emit("# HELP artex_engine Live engine state of the active task.\n")
		emit("# TYPE artex_engine_active_llm_calls gauge\n")
		emit("# TYPE artex_engine_paused gauge\n")
		emit("artex_engine_active_llm_calls{task=%s} %d\n", tid, s.engine.ActiveLLMCalls(task.ID))
		paused := 0
		if s.engine.IsPaused(task.ID) {
			paused = 1
		}
		emit("artex_engine_paused{task=%s} %d\n", tid, paused)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
