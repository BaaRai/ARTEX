package server

import (
	"context"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmrec"
)

// Hierarchical run budgets (agent/budget.go), off unless an ARTEX_*_BUDGET_* env
// var is set. Every helper here is a no-op when budgetFor returns nil.

// budgetFor returns the task's budget ledger, created on first use from the env;
// nil when no budget is configured (passthrough).
func (e *Engine) budgetFor(taskID string) *agent.BudgetLedger {
	if v, ok := e.budgets.Load(taskID); ok {
		return v.(*agent.BudgetLedger)
	}
	created := agent.NewBudgetLedger(agent.BudgetsFromEnv())
	e.seedBudget(taskID, created)
	v, loaded := e.budgets.LoadOrStore(taskID, created)
	if loaded {
		return v.(*agent.BudgetLedger)
	}
	return created
}

// seedBudget rebuilds spent tokens and turns from llm_usage for every new
// ledger. budgetFor calls it on first use, and again after resetSettledRun or
// StopTask deletes the ledger in this same process. The in-memory sink runs
// before the row is inserted, so a call that happens after this seed is
// counted once. A nil ledger means no budget is configured and nothing is read.
// The per-worker estimate is restored best-effort too (restoreWorkerEstimate),
// so a restarted task re-estimates its workers from history instead of the
// defaults.
func (e *Engine) seedBudget(taskID string, ledger *agent.BudgetLedger) {
	if ledger == nil || e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return
	}
	tokens, turns, err := e.m.pg.TaskLLMSpend(taskID)
	if err != nil {
		log.Printf("[budget] task %s: cannot restore spend from llm_usage: %v", taskID, err)
		return
	}
	if tokens > 0 || turns > 0 {
		ledger.RestoreSpend(agent.Spend{Tokens: tokens, Turns: turns})
		log.Printf("[budget] task %s restored %d tokens / %d turns from llm_usage", taskID, tokens, turns)
	}
	e.restoreWorkerEstimate(taskID, ledger)
}

// restoreWorkerEstimate seeds the ledger's per-worker average from history so
// a restarted task does not re-estimate its workers at the defaults: the
// worker-lane spend divided by the exploration's finished intents. One worker
// run settles in one terminal intent, so the quotient approximates the average
// run cost; rows of workers still running have no finished intent yet and bias
// the average slightly high, which only makes the dispatch gate a little
// earlier. Any missing piece (no live task row, no finished intents, no worker
// usage) leaves the defaults in place.
func (e *Engine) restoreWorkerEstimate(taskID string, ledger *agent.BudgetLedger) {
	t, ok := e.m.Task(taskID)
	if !ok || t.Store == nil {
		return
	}
	wt, wturns, err := e.m.pg.TaskWorkerSpend(taskID)
	if err != nil {
		log.Printf("[budget] task %s: cannot restore worker spend from llm_usage: %v", taskID, err)
		return
	}
	if wt == 0 && wturns == 0 {
		return
	}
	runs, err := t.Store.CountFinishedIntents()
	if err != nil || runs <= 0 {
		return
	}
	ledger.RestoreWorkerRuns(int64(runs), agent.Spend{Tokens: wt, Turns: wturns})
	log.Printf("[budget] task %s restored worker estimate ~%d tokens / %d turns per run (%d runs)",
		taskID, wt/int64(runs), wturns/int64(runs), runs)
}

// budgetStop is the enforcement point of a planner round: it logs the remaining
// budget and, once no planner+worker cycle can be afforded any more, starts the
// forced wrap-up (exactly once: the settle sequence with the budget words) and
// reports that the normal round must not run. ctx is the planner loop's context.
func (e *Engine) budgetStop(ctx context.Context, t *Task) bool {
	l := e.budgetFor(t.ID)
	if l == nil {
		return false
	}
	st := l.State()
	log.Printf("[budget] task %s planner round: %s", t.ID, st.Line())
	if st.Plan {
		return false
	}
	if l.BeginWrapup() {
		log.Printf("[budget] task %s cannot afford another planner+worker cycle (planner estimate %d tokens / %d turns, worker estimate %d tokens / %d turns), forced wrap-up",
			t.ID, st.PlannerEstimate.Tokens, st.PlannerEstimate.Turns, st.Estimate.Tokens, st.Estimate.Turns)
		e.settleTask(ctx, t, true)
	}
	return true
}

// budgetRoundCtx attaches a planner round's budget (the one-line remaining
// budget, the wrap-up flag, and its per-round meter) and meters the round's
// own calls into both the round meter and the task ledger.
func (e *Engine) budgetRoundCtx(ctx context.Context, t *Task, wrapup bool) context.Context {
	l := e.budgetFor(t.ID)
	if l == nil {
		return ctx
	}
	m := l.StartPlannerRound(wrapup)
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), WrapUp: wrapup, Meter: m})
	return llmrec.WithUsageSink(ctx, m.Record)
}

// budgetBlocksClaim reports whether a worker must not claim a new intent: the
// remaining task budget is below one worker's cost estimate, or the wrap-up started.
func (e *Engine) budgetBlocksClaim(taskID string) bool {
	l := e.budgetFor(taskID)
	return l != nil && !l.State().Dispatch
}

// fanoutCapFor maps the task's effort zone to the per-round add_intent cap
// (onda 3.1): margin/exhaustion ⇒ 1 (single-file), thin runway (remaining
// tokens < 4× one worker's estimated cost) ⇒ 2, otherwise 4 — parity with
// the prompt advisory, so behavior only tightens as the budget thins.
// Estimate ≤ 0 (no finished runs yet) or Unlimited remaining ⇒ normal zone.
func fanoutCapFor(b agent.BudgetState) int {
	if b.AtMargin || b.HardExhausted {
		return 1
	}
	est := b.Estimate.Tokens
	if est <= 0 || b.Remaining.Tokens == agent.Unlimited {
		return 4
	}
	if b.Remaining.Tokens < 4*est {
		return 2
	}
	return 4
}

// budgetBlocksPlan reports whether a normal planner round (or terminal revival)
// must not start: the remaining task budget cannot cover a planner+worker cycle,
// or the wrap-up has already started.
func (e *Engine) budgetBlocksPlan(taskID string) bool {
	l := e.budgetFor(taskID)
	return l != nil && !l.State().Plan
}

// budgetHardExhausted reports whether lifetime task spend has exceeded the
// configured task budget plus its wrap-up reserve (circuit breaker).
func (e *Engine) budgetHardExhausted(taskID string) bool {
	l := e.budgetFor(taskID)
	return l != nil && l.State().HardExhausted
}

// budgetIntent opens the meter of one worker run: ctx meters its calls and
// clamps its turns; the returned meter feeds the tool hook. nil = no budget.
func (e *Engine) budgetIntent(ctx context.Context, taskID string) (context.Context, *agent.IntentMeter) {
	l := e.budgetFor(taskID)
	if l == nil {
		return ctx, nil
	}
	m := l.StartIntent()
	return llmrec.WithUsageSink(agent.WithIntentMeter(ctx, m), m.Record), m
}
