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

// promLabel quotes a label value for prometheus-text. Only backslash, quote and
// newline are escaped: Go's %q escapes more, and prometheus rejects those.
func promLabel(v string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v) + `"`
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	ctx := r.Context()
	var b strings.Builder

	// family writes one metric's HELP/TYPE pair and its samples as one group,
	// as the text format requires. A sample is "{labels} value" or " value".
	family := func(name, help string, samples []string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		for _, sample := range samples {
			b.WriteString(name + sample + "\n")
		}
	}

	// Identity.
	family("artex_build_info", "Identity of this panel build.", []string{"{version=" + promLabel(BuildVersion) + "} 1"})

	// Database footprint of the retention-owned tables (audit A2 loop).
	rows, err := pg.QueryContext(ctx, `
SELECT relname, pg_total_relation_size(oid)::bigint
FROM pg_class WHERE relname = ANY($1::text[])`, metricsRetentionTables)
	if err != nil {
		log.Printf("[metrics] db_table_bytes skipped: %v", err)
	} else {
		var sizes []string
		for rows.Next() {
			var name string
			var size int64
			if err := rows.Scan(&name, &size); err != nil {
				log.Printf("[metrics] db_table_bytes scan: %v", err)
				break
			}
			sizes = append(sizes, fmt.Sprintf("{table=%s} %d", promLabel(name), size))
		}
		if err := rows.Err(); err != nil {
			log.Printf("[metrics] db_table_bytes rows: %v", err)
		}
		rows.Close()
		family("artex_db_table_bytes", "Total relation size of a retention-owned table.", sizes)
	}

	// Refusal corpus of the last 24h — the prompt-bug signal of onda 3.2,
	// same query as /api/refusals/stats with a fixed window.
	cats, err := pg.RefusalCategoryCounts(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		log.Printf("[metrics] refusals skipped: %v", err)
	} else {
		var total, terminal, burned []string
		for _, c := range cats {
			labels := "{category=" + promLabel(c.Category) + "} "
			total = append(total, fmt.Sprintf("%s%d", labels, c.Total))
			terminal = append(terminal, fmt.Sprintf("%s%d", labels, c.Terminal))
			burned = append(burned, fmt.Sprintf("%s%d", labels, c.BurnedTokens))
		}
		family("artex_refusals_24h", "Total refusals per category in the last 24h.", total)
		family("artex_refusals_24h_terminal", "Terminal refusals per category in the last 24h.", terminal)
		family("artex_refusals_24h_burned_tokens", "Input and cache-write tokens burned by refusals per category in the last 24h.", burned)
	}

	// Asset inventory by type (shared across tasks, same source as /api/stats).
	if assets := s.m.Assets(); assets != nil {
		counts, err := assets.CountsByType()
		if err != nil {
			log.Printf("[metrics] assets skipped: %v", err)
		} else {
			var samples []string
			for t, n := range counts {
				samples = append(samples, fmt.Sprintf("{type=%s} %d", promLabel(t), n))
			}
			family("artex_assets", "Assets known per type.", samples)
		}
	}

	// In-memory traffic flows, when the traffic store is wired.
	if tr := s.m.Traffic(); tr != nil {
		if c, err := tr.Count(); err == nil {
			family("artex_traffic_flows", "Flows held by the in-memory traffic store.", []string{fmt.Sprintf(" %d", c)})
		}
	}

	// Task-scoped families bind to the ACTIVE task (empty ?task like /api/stats).
	// With no active task they are simply absent — a gauge with no subject is
	// noise, not zero.
	task := s.m.ResolveTask("")
	if task != nil {
		tid := "task=" + promLabel(task.ID)
		one := func(v any) []string { return []string{fmt.Sprintf("{%s} %v", tid, v)} }

		sum, err := pg.TaskInterceptPendingSummary(ctx, task.ID)
		if err != nil {
			log.Printf("[metrics] intercept_pending skipped: %v", err)
		} else {
			var agents []string
			for _, a := range sum.Agents {
				agents = append(agents, fmt.Sprintf("{%s,agent=%s} %d", tid, promLabel(a.AgentName), a.Count))
			}
			family("artex_intercept_pending", "Pending intercept approvals of the active task, per agent.", agents)
			family("artex_intercept_pending_total", "Pending intercept approvals of the active task.", one(sum.Total))
		}

		ledger, err := pg.CostLedger(ctx, task.ID, time.Time{})
		if err != nil {
			log.Printf("[metrics] llm cost skipped: %v", err)
		} else {
			var calls, input, output, cost []string
			for _, row := range ledger {
				labels := fmt.Sprintf("{%s,lane=%s,model=%s} ", tid, promLabel(row.Lane), promLabel(row.Model))
				calls = append(calls, fmt.Sprintf("%s%d", labels, row.Calls))
				input = append(input, fmt.Sprintf("%s%d", labels, row.InputTokens))
				output = append(output, fmt.Sprintf("%s%d", labels, row.OutputTokens))
				cost = append(cost, fmt.Sprintf("%s%g", labels, row.EstCostEur))
			}
			const scope = " of the active task per lane×model (full history)."
			family("artex_llm_calls", "LLM calls"+scope, calls)
			family("artex_llm_input_tokens", "LLM input tokens"+scope, input)
			family("artex_llm_output_tokens", "LLM output tokens"+scope, output)
			family("artex_llm_est_cost_eur", "Estimated LLM cost in EUR"+scope, cost)
		}

		if task.Store != nil {
			intents, _ := task.Store.ListByKind(db.KindIntent, 100000)
			running := 0
			for _, in := range intents {
				if in.State == "running" {
					running++
				}
			}
			goals, _ := task.Store.ListByKind(db.KindGoal, 10000)
			met := 0
			for _, g := range goals {
				if g.State == "met" {
					met++
				}
			}
			family("artex_task_intents_running", "Running intents of the active task.", one(running))
			family("artex_task_goals_met", "Met goals of the active task.", one(met))
			family("artex_task_goals_total", "Goals of the active task.", one(len(goals)))
		}

		paused := 0
		if s.engine.IsPaused(task.ID) {
			paused = 1
		}
		family("artex_engine_active_llm_calls", "LLM calls in flight for the active task.", one(s.engine.ActiveLLMCalls(task.ID)))
		family("artex_engine_paused", "1 when the active task is paused.", one(paused))
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
