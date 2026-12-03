package server

import (
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/mkilijanek/artex/budget"
)

// budgetAPIIntents is how many intents GET /api/tasks/{id}/budget lists, the largest by tokens.
const budgetAPIIntents = 20

// budgetSpendDTO is one meter's spend. Cost is null with cost_unknown true when a used bucket has
// no price or the fresh input is unknown.
type budgetSpendDTO struct {
	Tokens           int64    `json:"tokens"`
	InputTokens      int64    `json:"input_tokens"`
	FreshInput       int64    `json:"fresh_input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	CacheReadTokens  int64    `json:"cache_read_tokens"`
	CacheWriteTokens int64    `json:"cache_write_tokens"`
	LLMCalls         int64    `json:"llm_calls"`
	ToolCalls        int64    `json:"tool_calls"`
	LLMSeconds       float64  `json:"llm_seconds"`
	CostEUR          *float64 `json:"cost_eur"`
	CostUnknown      bool     `json:"cost_unknown"`
}

// budgetLimitsDTO holds one level's limits. A null value is unlimited.
type budgetLimitsDTO struct {
	Tokens    *int64   `json:"tokens"`
	LLMCalls  *int64   `json:"llm_calls"`
	ToolCalls *int64   `json:"tool_calls"`
	CostEUR   *float64 `json:"cost_eur"`
}

// budgetTimeDTO is the task clock: unix seconds rendered as RFC 3339, null when not stamped yet.
type budgetTimeDTO struct {
	FirstRunAt       *string `json:"first_run_at"`
	DeadlineAt       *string `json:"deadline_at"`
	ElapsedSeconds   *int64  `json:"elapsed_seconds"`
	RemainingSeconds *int64  `json:"remaining_seconds"`
}

type budgetIntentDTO struct {
	ID int64 `json:"id"`
	budgetSpendDTO
}

type budgetCrossingDTO struct {
	Level     string  `json:"level"`
	ID        int64   `json:"id"`
	Dimension string  `json:"dimension"`
	Line      float64 `json:"line"`
	Reserve   bool    `json:"reserve"`
	Spent     float64 `json:"spent"`
	At        *string `json:"at"`
}

// budgetDTO is the observe-only budget of one task. Mode off is answered with the mode alone.
type budgetDTO struct {
	Mode                  string              `json:"mode"`
	Source                string              `json:"source"`
	Since                 string              `json:"since"`
	RehydrateError        bool                `json:"rehydrate_error"`
	ToolCallsPartial      bool                `json:"tool_calls_partial"`
	PricesStale           bool                `json:"prices_stale"`
	ToolCallsExcluded     []string            `json:"tool_calls_excluded"`
	PlannerRound          int                 `json:"planner_round"`
	Task                  budgetSpendDTO      `json:"task"`
	TaskLimits            budgetLimitsDTO     `json:"task_limits"`
	IntentLimits          budgetLimitsDTO     `json:"intent_limits"`
	EffectiveIntentLimits budgetLimitsDTO     `json:"effective_intent_limits"`
	Time                  budgetTimeDTO       `json:"time"`
	Intents               []budgetIntentDTO   `json:"intents"`
	IntentsTotal          int                 `json:"intents_total"`
	IntentsOmitted        int                 `json:"intents_omitted"`
	IntentsOverflow       bool                `json:"intents_overflow"`
	RoundsOverflow        bool                `json:"rounds_overflow"`
	Crossings             []budgetCrossingDTO `json:"crossings"`
	CrossingsDropped      int                 `json:"crossings_dropped"`
	RowsRejected          int64               `json:"rows_rejected"`
}

// taskBudget answers GET /api/tasks/{id}/budget with the observe-only budget ledger of the task.
// The task is resolved first, so an unknown or deleting task answers 404 before any ledger work.
// Numbers, ids, profile names and flags only: no prompt, tool argument or model output.
func (s *Server) taskBudget(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	snap, ok, err := s.engine.BudgetSnapshotContext(r.Context(), t.ID)
	if err != nil {
		// The client went away or its deadline passed; the reads it started stop with it.
		writeErr(w, http.StatusServiceUnavailable, "budget read did not complete")
		return
	}
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if snap.Mode == budgetModeOff {
		writeJSON(w, 200, map[string]string{"mode": budgetModeOff})
		return
	}
	life := t.lifecycleSnapshot()
	writeJSON(w, 200, budgetAnswer(snap, life.FirstRunAt, life.DeadlineAt, time.Now()))
}

// budgetAnswer builds the answer for a snapshot in mode observe. The intents are cut to the
// budgetAPIIntents largest by tokens; intents_total and intents_omitted say how many were left out.
func budgetAnswer(snap BudgetSnapshot, firstRunAt, deadlineAt int64, now time.Time) budgetDTO {
	l := snap.Ledger
	out := budgetDTO{
		Mode:              snap.Mode,
		Source:            snap.Source,
		Since:             rfc3339(snap.Since),
		RehydrateError:    snap.RehydrateError,
		ToolCallsPartial:  snap.ToolCallsPartial,
		PricesStale:       snap.PricesStale,
		ToolCallsExcluded: append([]string{}, snap.ToolCallsExcluded...),
		PlannerRound:      snap.PlannerRound,
		Task:              budgetSpendOut(l.Task, l.CostEUR, l.CostUnknown),
		TaskLimits:        budgetLimitsOut(snap.TaskLimits),
		IntentLimits:      budgetLimitsOut(snap.IntentLimits),
		Time:              budgetTimeOut(firstRunAt, deadlineAt, now),
		IntentsTotal:      len(l.Intents),
		IntentsOverflow:   l.IntentOverflow.Folded,
		RoundsOverflow:    l.RoundOverflow.Folded,
		CrossingsDropped:  l.CrossingsDropped,
		RowsRejected:      l.RowsRejected,
	}
	// What one more intent could get now: its own limit, cut by what the task has left.
	remaining := budget.Limits{
		Tokens:    budgetRemainingInt(snap.TaskLimits.Tokens, l.Task.Tokens),
		LLMCalls:  budgetRemainingInt(snap.TaskLimits.LLMCalls, l.Task.LLMCalls),
		ToolCalls: budgetRemainingInt(snap.TaskLimits.ToolCalls, l.Task.ToolCalls),
		CostEUR:   budgetRemainingCost(snap.TaskLimits.CostEUR, l.CostEUR),
	}
	effective := budget.Effective(snap.IntentLimits, remaining, budget.Reserve(snap.TaskLimits))
	out.EffectiveIntentLimits = budgetLimitsOut(effective)
	if l.CostUnknown && !math.IsInf(snap.TaskLimits.CostEUR, 1) {
		// The cost left is not computable while a used bucket is unpriced: null, not a guess.
		out.EffectiveIntentLimits.CostEUR = nil
	}

	intents := append([]budget.MeterSnapshot(nil), l.Intents...)
	sort.Slice(intents, func(i, j int) bool {
		if intents[i].Spend.Tokens != intents[j].Spend.Tokens {
			return intents[i].Spend.Tokens > intents[j].Spend.Tokens
		}
		return intents[i].ID < intents[j].ID
	})
	if len(intents) > budgetAPIIntents {
		intents = intents[:budgetAPIIntents]
	}
	out.Intents = make([]budgetIntentDTO, 0, len(intents))
	for _, m := range intents {
		out.Intents = append(out.Intents, budgetIntentDTO{ID: m.ID, budgetSpendDTO: budgetSpendOut(m.Spend, m.CostEUR, m.CostUnknown)})
	}
	out.IntentsOmitted = out.IntentsTotal - len(out.Intents)

	out.Crossings = make([]budgetCrossingDTO, 0, len(l.Crossings))
	for _, c := range l.Crossings {
		out.Crossings = append(out.Crossings, budgetCrossingDTO{
			Level: c.Level, ID: c.ID, Dimension: c.Dimension, Line: c.Line, Reserve: c.Reserve, Spent: c.Spent,
			At: budgetTimeString(c.At),
		})
	}
	return out
}

func budgetSpendOut(s budget.Spend, costEUR float64, costUnknown bool) budgetSpendDTO {
	out := budgetSpendDTO{
		Tokens:           s.Tokens,
		InputTokens:      s.Input,
		FreshInput:       s.FreshInput,
		OutputTokens:     s.Output,
		CacheReadTokens:  s.CacheRead,
		CacheWriteTokens: s.CacheWrite,
		LLMCalls:         s.LLMCalls,
		ToolCalls:        s.ToolCalls,
		LLMSeconds:       s.LLMTime.Seconds(),
		CostUnknown:      costUnknown,
	}
	if !costUnknown {
		out.CostEUR = &costEUR
	}
	return out
}

// budgetLimitsOut maps unlimited (budget.Unlimited) to null in every dimension.
func budgetLimitsOut(l budget.Limits) budgetLimitsDTO {
	out := budgetLimitsDTO{
		Tokens:    budgetIntPtr(l.Tokens),
		LLMCalls:  budgetIntPtr(l.LLMCalls),
		ToolCalls: budgetIntPtr(l.ToolCalls),
	}
	if !math.IsInf(l.CostEUR, 1) {
		c := l.CostEUR
		out.CostEUR = &c
	}
	return out
}

func budgetIntPtr(v int64) *int64 {
	if v == math.MaxInt64 {
		return nil
	}
	return &v
}

// budgetRemainingInt is the limit minus the spend; an unlimited limit stays unlimited.
func budgetRemainingInt(limit, spent int64) int64 {
	if limit == math.MaxInt64 {
		return limit
	}
	return limit - spent
}

// budgetRemainingCost is the cost limit minus the cost spent; an unlimited limit stays unlimited.
func budgetRemainingCost(limit, spent float64) float64 {
	if math.IsInf(limit, 1) {
		return limit
	}
	return limit - spent
}

// budgetTimeOut reports the task clock from its stamped unix seconds. Elapsed and remaining are
// null until the task has run (first_run_at) and has a deadline (deadline_at).
func budgetTimeOut(firstRunAt, deadlineAt int64, now time.Time) budgetTimeDTO {
	out := budgetTimeDTO{
		FirstRunAt: budgetUnixString(firstRunAt),
		DeadlineAt: budgetUnixString(deadlineAt),
	}
	if firstRunAt > 0 {
		v := max(0, now.Unix()-firstRunAt)
		out.ElapsedSeconds = &v
	}
	if deadlineAt > 0 {
		v := max(0, deadlineAt-now.Unix())
		out.RemainingSeconds = &v
	}
	return out
}

func budgetUnixString(unix int64) *string {
	if unix <= 0 {
		return nil
	}
	return budgetTimeString(time.Unix(unix, 0))
}

func budgetTimeString(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := rfc3339(t)
	return &s
}
