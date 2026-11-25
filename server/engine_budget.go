package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/budget"
	"github.com/mkilijanek/artex/db"
)

// Observe-only budget ledger of the engine. It meters what a task spends (LLM calls and their
// tokens, tool calls) next to the persisted usage rows and logs when a candidate limit would have
// stopped it. It never stops, clamps, refuses or reroutes anything and adds nothing to a prompt.
//
// The ledgers (one per task) are owned by the Engine and written from exactly two places: the
// process-wide LLM usage hook and the tool call hook, both installed by wireBudget before any
// runtime is restored. They run on the caller's goroutine and do no I/O, except the one bounded
// seed query that builds a ledger from llm_usage and tool_usage the first time a task is metered.
// The API reads a ledger through BudgetSnapshot and never creates or stores one.

const (
	// budgetMaxLedgers bounds the ledger map. At the cap the least recently updated ledger is
	// evicted, a task that is gone or terminal first.
	budgetMaxLedgers = 512

	budgetModeObserve = "observe"
	budgetModeOff     = "off"

	// Where a snapshot came from.
	budgetSourceLiveOnly   = "live_only"  // no seed (no database, or the seed failed)
	budgetSourceRehydrated = "rehydrated" // seeded from the persisted rows, then metered live
	budgetSourceSnapshot   = "snapshot"   // one-shot: computed from the seed queries, not stored
)

// budgetSeedTimeout bounds the seed (usage, tool and price queries together) of one ledger.
// A variable so tests can shorten it.
var budgetSeedTimeout = 2 * time.Second

// budgetProcessStart is reported as "since" in every snapshot: counts are live from here on.
var budgetProcessStart = time.Now()

// errBudgetNoDatabase marks a seed that has nothing to read from. It is not a failure.
var errBudgetNoDatabase = errors.New("budget: no recorder database")

// budgetConfig is the mode and the candidate limits, read once per engine from the environment.
type budgetConfig struct {
	Off    bool
	Task   budget.Limits
	Intent budget.Limits
}

func (c budgetConfig) modeName() string {
	if c.Off {
		return budgetModeOff
	}
	return budgetModeObserve
}

// budgetWarner prints each message once per key. The process-wide instance makes "once per
// process" true across engines; tests use their own.
type budgetWarner struct {
	mu   sync.Mutex
	seen map[string]bool
	logf func(format string, args ...any)
}

var processBudgetWarner = &budgetWarner{logf: log.Printf}

func (w *budgetWarner) once(key, format string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[key] {
		return
	}
	if w.seen == nil {
		w.seen = map[string]bool{}
	}
	w.seen[key] = true
	w.logf(format, args...)
}

// Environment variables of the candidate limits. The first four are the names upstream uses.
const (
	envBudgetMode      = "ARTEX_BUDGET"
	envTaskTokens      = "ARTEX_TASK_BUDGET_TOKENS"
	envTaskTurns       = "ARTEX_TASK_BUDGET_TURNS"
	envIntentTokens    = "ARTEX_INTENT_BUDGET_TOKENS"
	envIntentTurns     = "ARTEX_INTENT_BUDGET_TURNS"
	envTaskCostEUR     = "ARTEX_TASK_BUDGET_COST_EUR"
	envTaskToolCalls   = "ARTEX_TASK_BUDGET_TOOL_CALLS"
	envIntentToolCalls = "ARTEX_INTENT_BUDGET_TOOL_CALLS"

	budgetAcceptedModes = "observe, off, 0, false, no, enforce, 1, true, on, yes"
)

// readBudgetConfig reads ARTEX_BUDGET and the limits. Unset, empty or 0 is unlimited; an invalid
// value is unlimited plus one warning that does not echo the value. Mode "enforce" is accepted
// and warned about once: this build only observes.
func readBudgetConfig(getenv func(string) string, w *budgetWarner) budgetConfig {
	cfg := budgetConfig{Task: budget.Unlimited, Intent: budget.Unlimited}
	mode := strings.ToLower(strings.TrimSpace(getenv(envBudgetMode)))
	switch mode {
	case "", "observe":
	case "off", "0", "false", "no":
		cfg.Off = true
		return cfg
	case "enforce", "1", "true", "on", "yes":
		w.once("enforce", "[budget] %s=%s requests enforcement, which this build does not implement; observing only", envBudgetMode, mode)
	default:
		w.once("mode", "[budget] %s is not one of %s; observing only", envBudgetMode, budgetAcceptedModes)
	}

	anySet := false
	intLimit := func(name string, dst *int64) {
		raw := strings.TrimSpace(getenv(name))
		if raw == "" {
			return
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			w.once("limit:"+name, "[budget] %s is not a non-negative integer; treated as unlimited", name)
			return
		}
		if v > 0 {
			*dst = v
			anySet = true
		}
	}
	intLimit(envTaskTokens, &cfg.Task.Tokens)
	intLimit(envTaskTurns, &cfg.Task.LLMCalls)
	intLimit(envTaskToolCalls, &cfg.Task.ToolCalls)
	intLimit(envIntentTokens, &cfg.Intent.Tokens)
	intLimit(envIntentTurns, &cfg.Intent.LLMCalls)
	intLimit(envIntentToolCalls, &cfg.Intent.ToolCalls)
	if raw := strings.TrimSpace(getenv(envTaskCostEUR)); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		switch {
		case err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0:
			w.once("limit:"+envTaskCostEUR, "[budget] %s is not a non-negative number; treated as unlimited", envTaskCostEUR)
		case v > 0:
			cfg.Task.CostEUR = v
			anySet = true
		}
	}
	if anySet {
		w.once("limits", "[budget] candidate limits are observed, not enforced: %s", describeBudgetLimits(cfg))
	}
	return cfg
}

// describeBudgetLimits lists the limits that are set, numbers only.
func describeBudgetLimits(cfg budgetConfig) string {
	var parts []string
	add := func(level, dim string, v int64) {
		if v != math.MaxInt64 {
			parts = append(parts, fmt.Sprintf("%s %s=%d", level, dim, v))
		}
	}
	add("task", "tokens", cfg.Task.Tokens)
	add("task", "turns", cfg.Task.LLMCalls)
	add("task", "tool_calls", cfg.Task.ToolCalls)
	if !math.IsInf(cfg.Task.CostEUR, 1) {
		parts = append(parts, "task cost_eur="+budgetNum(cfg.Task.CostEUR))
	}
	add("intent", "tokens", cfg.Intent.Tokens)
	add("intent", "turns", cfg.Intent.LLMCalls)
	add("intent", "tool_calls", cfg.Intent.ToolCalls)
	return strings.Join(parts, ", ")
}

// budgetState is the engine's ledger map and the switches around it. The zero value is usable.
type budgetState struct {
	cfgOnce sync.Once
	cfg     budgetConfig

	mu      sync.Mutex // guards ledgers, tick and each entry's used
	ledgers map[string]*budgetEntry
	tick    uint64

	wired         atomic.Bool  // wireBudget ran
	runBeforeWire atomic.Int64 // runs started before the hooks were installed

	// Seams for tests; nil means the engine's database and the process environment.
	getenv     func(string) string
	warner     *budgetWarner
	loadSeed   func(ctx context.Context, taskID string) (db.BudgetSeed, error)
	loadPrices func(ctx context.Context) (map[string]budget.Prices, error)
}

// budgetEntry is one task's ledger. ready is closed once the seed is done (or has failed); every
// hook call for the task waits on it, so a call is counted after the seed and never twice.
type budgetEntry struct {
	taskID string
	ledger *budget.Ledger
	ready  chan struct{}
	used   uint64 // LRU position, guarded by budgetState.mu

	// Written before ready is closed, read only after it.
	source         string
	rehydrateError bool
	seededRows     bool

	pricesStale atomic.Bool
}

func (b *budgetState) config() budgetConfig {
	b.cfgOnce.Do(func() {
		getenv, w := b.getenv, b.warner
		if getenv == nil {
			getenv = os.Getenv
		}
		if w == nil {
			w = processBudgetWarner
		}
		b.cfg = readBudgetConfig(getenv, w)
	})
	return b.cfg
}

// budgetTaskLive reports whether the task exists and is not being deleted. Only such a task gets
// a ledger from a hook call, so a call that outlives its task cannot recreate one.
func (e *Engine) budgetTaskLive(taskID string) bool {
	if e.m == nil || e.IsDeleting(taskID) {
		return false
	}
	_, ok := e.m.Task(taskID)
	return ok
}

// budgetEntryFor returns the ledger of a task, creating and seeding it on first use. It returns
// nil in mode off and for a task that does not exist. Callers that find the entry while it is
// being seeded wait for the seed, which is bounded by budgetSeedTimeout.
func (e *Engine) budgetEntryFor(taskID string) *budgetEntry {
	b := &e.budget
	if b.config().Off || !e.budgetTaskLive(taskID) {
		return nil
	}
	b.mu.Lock()
	ent := b.ledgers[taskID]
	creator := ent == nil
	if creator {
		if b.ledgers == nil {
			b.ledgers = map[string]*budgetEntry{}
		}
		if len(b.ledgers) >= budgetMaxLedgers {
			e.budgetEvictOneLocked()
		}
		ent = &budgetEntry{taskID: taskID, ready: make(chan struct{})}
		b.ledgers[taskID] = ent
	}
	b.tick++
	ent.used = b.tick
	b.mu.Unlock()
	if creator {
		e.budgetInit(ent, true)
	} else {
		<-ent.ready
	}
	return ent
}

// budgetEvictOneLocked removes the least recently updated ledger of a task that is gone, else of
// a terminal task, else of any task; a ledger still being seeded is the last choice. Eviction
// loses only what the restart table lists as reset: the next call rebuilds from llm_usage.
func (e *Engine) budgetEvictOneLocked() {
	b := &e.budget
	rank := func(ent *budgetEntry) int {
		select {
		case <-ent.ready:
		default:
			return 3
		}
		t, ok := e.m.Task(ent.taskID)
		switch {
		case !ok:
			return 0
		case isTerminalStatus(t.lifecycleSnapshot().Status):
			return 1
		}
		return 2
	}
	var victim *budgetEntry
	victimRank := 0
	for _, ent := range b.ledgers {
		r := rank(ent)
		if victim == nil || r < victimRank || (r == victimRank && ent.used < victim.used) {
			victim, victimRank = ent, r
		}
	}
	if victim != nil {
		delete(b.ledgers, victim.taskID)
	}
}

// budgetEvict drops the ledger of a task (task deleted or archived: nothing could rebuild it).
func (e *Engine) budgetEvict(taskID string) {
	e.budget.mu.Lock()
	delete(e.budget.ledgers, taskID)
	e.budget.mu.Unlock()
}

// budgetInit builds the ledger of ent from the persisted rows and closes ent.ready. A failure
// leaves an empty ledger that is metered live only, flagged rehydrate_error; it is logged once as
// a SQLSTATE or a class word, never with the error text. A panic is contained the same way.
// verbose is false for a one-shot snapshot, which must not log the seeded crossings again.
func (e *Engine) budgetInit(ent *budgetEntry, verbose bool) {
	b := &e.budget
	cfg := b.config()
	ent.ledger = budget.NewLedger(cfg.Task, cfg.Intent)
	ent.source = budgetSourceLiveOnly
	defer close(ent.ready)
	defer func() {
		if r := recover(); r != nil {
			ent.rehydrateError = true
			ent.source = budgetSourceLiveOnly
			log.Printf("[budget] task %s rehydration failed: panic", ent.taskID)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), budgetSeedTimeout)
	defer cancel()
	seed, err := e.budgetLoadSeed(ctx, ent.taskID)
	if errors.Is(err, errBudgetNoDatabase) {
		return // nothing to read from: live only, and not an error
	}
	if err != nil {
		ent.rehydrateError = true
		log.Printf("[budget] task %s rehydration failed: %s", ent.taskID, budgetErrClass(err))
		return
	}
	prices, perr := e.budgetLoadPrices(ctx)
	if perr != nil {
		ent.pricesStale.Store(true)
		log.Printf("[budget] task %s prices unavailable: %s", ent.taskID, budgetErrClass(perr))
	} else {
		ent.ledger.SetPrices(prices)
	}
	if err := ent.ledger.Seed(seed.Rows, seed.ToolCalls); err != nil {
		ent.rehydrateError = true
		log.Printf("[budget] task %s rehydration failed: %s", ent.taskID, budgetErrClass(err))
		return
	}
	ent.source = budgetSourceRehydrated
	ent.seededRows = len(seed.Rows) > 0 || len(seed.ToolCalls) > 0
	// Crossings already passed by the seeded spend carry no time and are not logged one by one.
	fresh, dropped := ent.ledger.TakeCrossings()
	if n := len(fresh) + dropped; n > 0 && verbose {
		log.Printf("[budget] task %s rehydrated with %d crossing(s) already passed (observe)", ent.taskID, n)
	}
}

func (e *Engine) budgetLoadSeed(ctx context.Context, taskID string) (db.BudgetSeed, error) {
	if f := e.budget.loadSeed; f != nil {
		return f(ctx, taskID)
	}
	if e.m == nil || e.m.pg == nil {
		return db.BudgetSeed{}, errBudgetNoDatabase
	}
	return e.m.pg.TaskBudgetSeed(ctx, taskID)
}

func (e *Engine) budgetLoadPrices(ctx context.Context) (map[string]budget.Prices, error) {
	if f := e.budget.loadPrices; f != nil {
		return f(ctx)
	}
	if e.m == nil || e.m.pg == nil {
		return nil, errBudgetNoDatabase
	}
	return e.m.pg.ProfilePrices(ctx)
}

// budgetErrClass names a failure without its text: the SQLSTATE of a database error, or a class word.
func budgetErrClass(err error) string {
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr):
		return "SQLSTATE " + pgErr.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, budget.ErrNegativeUsage):
		return "negative usage value"
	}
	return "SQLSTATE unknown"
}

// budgetOnUsage is the LLM usage hook: it counts one recorded call (the row about to be inserted)
// into the ledger of its task. The row is hooked before its insert, so a seed never contains it.
func (e *Engine) budgetOnUsage(u db.LLMUsage) {
	ent := e.budgetEntryFor(u.TaskID)
	if ent == nil {
		return
	}
	round := 0
	if u.Worker == "planner" {
		// llm_usage.round_no is the call ordinal of a session, not the planner round: the round
		// is the engine's counter. Other lanes are metered at round 0 (no planner round).
		if v, ok := e.plannerRound.Load(u.TaskID); ok {
			round, _ = v.(int)
		}
	}
	err := ent.ledger.AddUsage(time.Now(), u.IntentID, round, u.ProfileName, budget.Usage{
		Input:      int64(u.InputTokens),
		Output:     int64(u.OutputTokens),
		CacheRead:  int64(u.CacheRead),
		CacheWrite: int64(u.CacheWrite),
		Latency:    time.Duration(u.LatencyMs) * time.Millisecond,
	})
	if err != nil {
		log.Printf("[budget] task %s usage row not counted: %s", u.TaskID, budgetErrClass(err))
		return
	}
	e.budgetLogCrossings(ent)
}

// budgetOnToolCall is the tool call hook: one tool call of a task run, counted by task and intent.
func (e *Engine) budgetOnToolCall(ri agent.RunInfo, _ string) {
	ent := e.budgetEntryFor(strconv.FormatInt(ri.TaskID, 10))
	if ent == nil {
		return
	}
	ent.ledger.AddToolCall(time.Now(), ri.IntentID, 0)
	e.budgetLogCrossings(ent)
}

// budgetLogCrossings logs every crossing recorded since the last call, once, numbers only.
// Observe mode: a crossing changes nothing but the log.
func (e *Engine) budgetLogCrossings(ent *budgetEntry) {
	fresh, dropped := ent.ledger.TakeCrossings()
	for _, c := range fresh {
		who := "task " + ent.taskID
		if c.Level == "intent" {
			who += " intent " + strconv.FormatInt(c.ID, 10)
		}
		verb := "would stop"
		if c.Reserve {
			verb = "would wrap up"
		}
		log.Printf("[budget] %s %s: %s %s/%s (observe)", who, verb, c.Dimension, budgetNum(c.Spent), budgetNum(c.Line))
	}
	if dropped > 0 {
		log.Printf("[budget] task %s %d crossing(s) not recorded: the record is full", ent.taskID, dropped)
	}
}

// budgetNum prints a number without an exponent: a count as an integer, a EUR amount in full.
func budgetNum(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// budgetRunStarted is called by Run for a task whose loops start. It builds the ledger early (from
// the persisted rows, so a restart shows its numbers at once) and notes a run that began before
// the hooks were installed: such a run can finish calls the ledger misses until the next restart.
func (e *Engine) budgetRunStarted(taskID string) {
	b := &e.budget
	if b.config().Off {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[budget] task %s ledger start failed: panic", taskID)
		}
	}()
	if !b.wired.Load() {
		b.runBeforeWire.Add(1)
		log.Printf("[budget] task %s started before the budget hooks were installed; its first calls may be missing until a restart", taskID)
	}
	e.budgetEntryFor(taskID)
}

// BudgetSnapshot is the read model of one task's budget ledger for the API. It holds numbers, ids,
// profile names and flags only.
type BudgetSnapshot struct {
	Mode              string // "observe" or "off"; nothing else is set in mode off
	Source            string // "live_only", "rehydrated" or "snapshot"
	Since             time.Time
	RehydrateError    bool // the seed failed: totals miss what was spent before this ledger existed
	ToolCallsPartial  bool // the seeded tool figure counts catalog tools only
	PricesStale       bool // the profile prices could not be read; cost uses the last prices or is unknown
	ToolCallsExcluded []string
	TaskLimits        budget.Limits
	IntentLimits      budget.Limits
	PlannerRound      int
	Ledger            budget.Snapshot
}

// BudgetSnapshot returns the ledger of a task. ok is false for a task that does not exist or is
// being deleted, and nothing is allocated for it. A task without a ledger of its own (never metered
// in this process, or evicted) gets a one-shot snapshot computed from the seed queries with
// Source "snapshot"; it is not stored, so no request can grow the ledger map. Costs follow the
// profile prices at the time of the read.
func (e *Engine) BudgetSnapshot(taskID string) (BudgetSnapshot, bool) {
	if !e.budgetTaskLive(taskID) {
		return BudgetSnapshot{}, false
	}
	cfg := e.budget.config()
	out := BudgetSnapshot{Mode: cfg.modeName(), Since: budgetProcessStart}
	if cfg.Off {
		return out, true
	}
	out.TaskLimits, out.IntentLimits = cfg.Task, cfg.Intent
	out.ToolCallsExcluded = agent.ToolCallsExcluded()
	if v, ok := e.plannerRound.Load(taskID); ok {
		out.PlannerRound, _ = v.(int)
	}

	e.budget.mu.Lock()
	ent := e.budget.ledgers[taskID]
	e.budget.mu.Unlock()
	if ent != nil {
		<-ent.ready
		out.Source = ent.source
		e.budgetRefreshPrices(ent)
	} else {
		// One-shot: the seed reads the prices as well, so no refresh. The entry is never stored.
		ent = &budgetEntry{taskID: taskID, ready: make(chan struct{})}
		e.budgetInit(ent, false)
		out.Source = budgetSourceSnapshot
	}
	out.RehydrateError = ent.rehydrateError
	out.ToolCallsPartial = ent.rehydrateError || ent.seededRows
	out.PricesStale = ent.pricesStale.Load()
	out.Ledger = ent.ledger.Snapshot()
	return out, true
}

// budgetRefreshPrices re-reads the profile prices so a price change shows in the next read. A
// failure keeps the last prices and flags the snapshot.
func (e *Engine) budgetRefreshPrices(ent *budgetEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), budgetSeedTimeout)
	defer cancel()
	prices, err := e.budgetLoadPrices(ctx)
	switch {
	case errors.Is(err, errBudgetNoDatabase):
	case err != nil:
		ent.pricesStale.Store(true)
		log.Printf("[budget] task %s prices unavailable: %s", ent.taskID, budgetErrClass(err))
	default:
		ent.ledger.SetPrices(prices)
		ent.pricesStale.Store(false)
	}
}
