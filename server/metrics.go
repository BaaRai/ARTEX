package server

import (
	"fmt"
	"log"
	"net/http"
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
// partial truth beats no truth, and the skip is never silent.
//
// Deliberate cuts, recorded so nobody "discovers" them later:
//   - the cost ledger exposes calls, input/output tokens and estimated USD per
//     lane×model; the cache_read/cache_write buckets stay in /api/cost-ledger
//     (they double the series for a number the USD estimate already prices);
//   - task sizes come from pg_total_relation_size over exactly the retention
//     tables (server/retention.go) — A2's "measure the DB after a cycle" loop
//     gets a permanent home instead of a one-off psql.

// metricsRetentionTables mirrors the pruned sources of Retention.PruneOnce.
var metricsRetentionTables = []string{
	"llm_records", "intercept_pending", "activity",
	"conversation_activities", "decision_ledger", "side_question_sessions",
}

// promEsc escapes a label value for prometheus-text (backslash, quote, newline).
func promEsc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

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
	emit("artex_build_info{version=%q} 1\n", BuildVersion)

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
			emit("artex_db_table_bytes{table=%q} %d\n", name, size)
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
	cats, err := pg.RefusalCategoryCounts(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		log.Printf("[metrics] refusals skipped: %v", err)
	} else {
		for _, c := range cats {
			emit("artex_refusals_24h{category=%q} %d\n", c.Category, c.Total)
			emit("artex_refusals_24h_terminal{category=%q} %d\n", c.Category, c.Terminal)
			emit("artex_refusals_24h_burned_tokens{category=%q} %d\n", c.Category, c.BurnedTokens)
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
				emit("artex_assets{type=%q} %d\n", t, n)
			}
		}
	}

	// In-memory traffic flows, when the traffic store is wired.
	if tr := s.m.Traffic(); tr != nil {
		emit("# HELP artex_traffic_flows Flows held by the in-memory traffic store.\n")
		emit("# TYPE artex_traffic_flows gauge\n")
		if c, err := tr.Count(); err == nil {
			emit("artex_traffic_flows %d\n", c)
		}
	}

	// Task-scoped families bind to the ACTIVE task (empty ?task like /api/stats).
	// With no active task they are simply absent — a gauge with no subject is
	// noise, not zero.
	task := s.m.ResolveTask("")
	if task != nil {
		tid := promEsc(task.ID)

		emit("# HELP artex_intercept_pending Pending intercept approvals of the active task, per agent.\n")
		emit("# TYPE artex_intercept_pending gauge\n")
		sum, err := pg.TaskInterceptPendingSummary(ctx, task.ID)
		if err != nil {
			log.Printf("[metrics] intercept_pending skipped: %v", err)
		} else {
			for _, a := range sum.Agents {
				emit("artex_intercept_pending{task=%q,agent=%q} %d\n", tid, promEsc(a.AgentName), a.Count)
			}
			emit("artex_intercept_pending_total{task=%q} %d\n", tid, sum.Total)
		}

		emit("# HELP artex_llm Per lane×model LLM usage of the active task (full history).\n")
		emit("# TYPE artex_llm gauge\n")
		ledger, err := pg.CostLedger(ctx, task.ID, time.Time{})
		if err != nil {
			log.Printf("[metrics] llm cost skipped: %v", err)
		} else {
			for _, row := range ledger {
				labels := fmt.Sprintf("task=%q,lane=%q,model=%q", tid, promEsc(row.Lane), promEsc(row.Model))
				emit("artex_llm_calls{%s} %d\n", labels, row.Calls)
				emit("artex_llm_input_tokens{%s} %d\n", labels, row.InputTokens)
				emit("artex_llm_output_tokens{%s} %d\n", labels, row.OutputTokens)
				emit("artex_llm_est_cost_usd{%s} %g\n", labels, row.EstCostUSD)
			}
		}

		if task.Store != nil {
			emit("# HELP artex_task_goals Goals of the active task (met vs total).\n")
			emit("# TYPE artex_task_goals gauge\n")
			intents, _ := task.Store.ListByKind(db.KindIntent, 100000)
			running := 0
			for _, in := range intents {
				if in.State == "running" {
					running++
				}
			}
			emit("artex_task_intents_running{task=%q} %d\n", tid, running)
			goals, _ := task.Store.ListByKind(db.KindGoal, 10000)
			met := 0
			for _, g := range goals {
				if g.State == "met" {
					met++
				}
			}
			emit("artex_task_goals_met{task=%q} %d\n", tid, met)
			emit("artex_task_goals_total{task=%q} %d\n", tid, len(goals))
		}

		emit("# HELP artex_engine Live engine state of the active task.\n")
		emit("# TYPE artex_engine gauge\n")
		emit("artex_engine_active_llm_calls{task=%q} %d\n", tid, s.engine.ActiveLLMCalls(task.ID))
		paused := 0
		if s.engine.IsPaused(task.ID) {
			paused = 1
		}
		emit("artex_engine_paused{task=%q} %d\n", tid, paused)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
