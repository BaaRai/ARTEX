package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// Hierarchical run budgets (agent/budget.go), off unless an ARTEX_*_BUDGET_* env
// var is set. Every helper here is a no-op when budgetFor returns nil.

const profilePricingCacheTTL = 30 * time.Second

// budgetFor returns the task's budget ledger, created on first use from the env;
// nil when no budget is configured (passthrough).
func (e *Engine) budgetFor(taskID string) (*agent.BudgetLedger, error) {
	if v, ok := e.budgets.Load(taskID); ok {
		return v.(*agent.BudgetLedger), nil
	}
	created := agent.NewBudgetLedger(agent.BudgetsFromEnv())
	if err := e.seedBudget(taskID, created); err != nil {
		// Leave the cache empty so a later successful read can restore the total.
		log.Printf("[budget] task %s: %v", taskID, err)
		return nil, err
	}
	v, _ := e.budgets.LoadOrStore(taskID, created)
	return v.(*agent.BudgetLedger), nil
}

// seedBudget rebuilds spent tokens, turns, and (when a cost cap is active) cost
// from llm_usage for every new ledger. budgetFor calls it on first use, and
// again after resetSettledRun or StopTask deletes the ledger in this same
// process. The in-memory sink runs before the row is inserted, so a call that
// happens after this seed is counted once. A nil ledger means no budget is
// configured and nothing is read. The restore does not rebuild per-worker
// averages, so the next worker estimate starts from the defaults until a worker
// finishes against this ledger.
func (e *Engine) seedBudget(taskID string, ledger *agent.BudgetLedger) error {
	if ledger == nil || e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return nil
	}
	tokens, turns, err := e.m.pg.TaskLLMSpend(taskID)
	if err != nil {
		return fmt.Errorf("cannot restore spend from llm_usage: %w", err)
	}
	var costMicros int64
	if ledger.HasCostBudget() {
		costMicros, err = e.m.pg.TaskLLMSpendCostMicros(taskID)
		if err != nil {
			return fmt.Errorf("cannot restore cost spend from llm_usage: %w", err)
		}
	}
	if tokens == 0 && turns == 0 && costMicros == 0 {
		return nil
	}
	ledger.RestoreSpend(agent.Spend{Tokens: tokens, Turns: turns, CostMicros: costMicros})
	if ledger.HasCostBudget() {
		log.Printf("[budget] task %s restored %d tokens / %d turns / cost %s from llm_usage",
			taskID, tokens, turns, agent.FormatCostMicros(costMicros))
	} else {
		log.Printf("[budget] task %s restored %d tokens / %d turns from llm_usage", taskID, tokens, turns)
	}
	return nil
}

// invalidateProfilePricing clears the cached profile price table so updated
// profile prices take effect on the next metered LLM call.
func (e *Engine) invalidateProfilePricing() {
	if e == nil {
		return
	}
	e.priceCacheMu.Lock()
	e.priceCacheAt = time.Time{}
	e.priceCacheByName = nil
	e.priceCacheMu.Unlock()
}

// clearUnpricedWarnings drops per-task unpriced-profile warning markers once
// a task resets or stops.
func (e *Engine) clearUnpricedWarnings(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	prefix := taskID + "\x00"
	e.unpricedWarned.Range(func(k, _ any) bool {
		if s, ok := k.(string); ok && strings.HasPrefix(s, prefix) {
			e.unpricedWarned.Delete(k)
		}
		return true
	})
}

func (e *Engine) profileForPricing(profileName string) *db.LLMProfile {
	if e == nil || profileName == "" {
		return nil
	}
	e.priceCacheMu.Lock()
	if e.priceCacheByName != nil && time.Since(e.priceCacheAt) < profilePricingCacheTTL {
		p := e.priceCacheByName[profileName]
		e.priceCacheMu.Unlock()
		return p
	}
	e.priceCacheMu.Unlock()

	if e.m == nil || e.m.pg == nil {
		return nil
	}
	profiles, err := e.m.pg.ListProfiles()
	if err != nil {
		log.Printf("[budget] failed to load LLM profiles for cost metering: %v", err)
		return nil
	}
	byName := make(map[string]*db.LLMProfile, len(profiles))
	for _, p := range profiles {
		if p == nil {
			continue
		}
		// First matching profile by id wins, matching ListProfiles and TaskLLMSpendCostMicros.
		if _, exists := byName[p.Name]; !exists {
			byName[p.Name] = p
		}
	}
	e.priceCacheMu.Lock()
	e.priceCacheByName = byName
	e.priceCacheAt = time.Now()
	p := byName[profileName]
	e.priceCacheMu.Unlock()
	return p
}

func (e *Engine) warnUnpricedOnce(taskID, profileName string) {
	if e == nil {
		return
	}
	label := profileName
	if label == "" {
		label = "(none)"
	}
	key := taskID + "\x00" + label
	if _, loaded := e.unpricedWarned.LoadOrStore(key, struct{}{}); !loaded {
		log.Printf("[budget] task %s: cost budget active but LLM profile %q has no prices configured; counting 0 cost (configure profile prices per 1M tokens to meter spend)", taskID, label)
	}
}

func (e *Engine) meterCostMicros(taskID string, l *agent.BudgetLedger, profileName string, u llm.Usage) int64 {
	if !l.HasCostBudget() {
		return 0
	}
	p := e.profileForPricing(profileName)
	micros, priced := db.UsageCostMicros(
		int64(u.InputTokens),
		int64(u.OutputTokens),
		int64(u.CacheReadTokens),
		int64(u.CacheWriteTokens),
		p,
	)
	if !priced {
		e.warnUnpricedOnce(taskID, profileName)
		return 0
	}
	return micros
}

// budgetStop is the enforcement point of a planner round: it logs the remaining
// budget and, once no planner+worker cycle can be afforded any more, starts the
// forced wrap-up (exactly once: the settle sequence with the budget words) and
// returns the ledger used for the decision and whether the round must stop.
func (e *Engine) budgetStop(ctx context.Context, t *Task) (*agent.BudgetLedger, bool) {
	l, err := e.budgetFor(t.ID)
	if err != nil {
		return nil, true // unknown spend blocks this round without settling the task
	}
	if l == nil {
		return nil, false
	}
	st := l.State()
	log.Printf("[budget] task %s planner round: %s", t.ID, st.Line())
	if st.Plan {
		return l, false
	}
	if l.BeginWrapup() {
		if st.Task.CostMicros != agent.Unlimited {
			log.Printf("[budget] task %s cannot afford another planner+worker cycle (cost %s/%s, planner estimate %d tokens / %d turns / cost %s, worker estimate %d tokens / %d turns / cost %s), forced wrap-up",
				t.ID,
				agent.FormatCostMicros(st.Spent.CostMicros), agent.FormatCostMicros(st.Task.CostMicros),
				st.PlannerEstimate.Tokens, st.PlannerEstimate.Turns, agent.FormatCostMicros(st.PlannerEstimate.CostMicros),
				st.Estimate.Tokens, st.Estimate.Turns, agent.FormatCostMicros(st.Estimate.CostMicros))
		} else {
			log.Printf("[budget] task %s cannot afford another planner+worker cycle (planner estimate %d tokens / %d turns, worker estimate %d tokens / %d turns), forced wrap-up",
				t.ID, st.PlannerEstimate.Tokens, st.PlannerEstimate.Turns, st.Estimate.Tokens, st.Estimate.Turns)
		}
		e.settleTask(ctx, t, true)
	}
	return l, true
}

// budgetRoundCtx attaches a planner round's budget (the one-line remaining
// budget, the wrap-up flag, and its per-round meter) and meters the round's
// own calls into both the round meter and the task ledger.
func (e *Engine) budgetRoundCtx(ctx context.Context, taskID string, l *agent.BudgetLedger, wrapup bool) context.Context {
	if l == nil {
		return ctx
	}
	m := l.StartPlannerRound(wrapup)
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), WrapUp: wrapup, Meter: m})
	return llmrec.WithProfileUsageSink(ctx, func(profileName string, u llm.Usage) {
		m.RecordWithCost(u, e.meterCostMicros(taskID, l, profileName, u))
	})
}

func budgetRoundCtx(ctx context.Context, l *agent.BudgetLedger, wrapup bool) context.Context {
	return (*Engine)(nil).budgetRoundCtx(ctx, "", l, wrapup)
}

// budgetBlocksClaim reports whether a worker must not claim a new intent: the
// remaining task budget is below one worker's cost estimate, or the wrap-up started.
func (e *Engine) budgetBlocksClaim(taskID string) bool {
	l, err := e.budgetFor(taskID)
	return err != nil || (l != nil && !l.State().Dispatch)
}

// checkPlanBudget distinguishes an exhausted budget from a failed restore.
func (e *Engine) checkPlanBudget(taskID string) error {
	l, err := e.budgetFor(taskID)
	if err != nil {
		return err
	}
	if l != nil && !l.State().Plan {
		return fmt.Errorf("task %s run budget is exhausted", taskID)
	}
	return nil
}

// budgetIntent opens the meter of one worker run: ctx meters its calls and
// clamps its turns; the returned meter feeds the tool hook. nil = no budget.
func (e *Engine) budgetIntent(ctx context.Context, taskID string, l *agent.BudgetLedger) (context.Context, *agent.IntentMeter) {
	if l == nil {
		return ctx, nil
	}
	m := l.StartIntent()
	ctx = agent.WithIntentMeter(ctx, m)
	ctx = llmrec.WithProfileUsageSink(ctx, func(profileName string, u llm.Usage) {
		m.RecordWithCost(u, e.meterCostMicros(taskID, l, profileName, u))
	})
	return ctx, m
}

func budgetIntent(ctx context.Context, l *agent.BudgetLedger) (context.Context, *agent.IntentMeter) {
	return (*Engine)(nil).budgetIntent(ctx, "", l)
}
