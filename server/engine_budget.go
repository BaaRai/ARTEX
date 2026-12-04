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
// runtime is restored. They run on the caller's goroutine and never wait for I/O: the first call
// for a task creates the ledger and starts a bounded seed (llm_usage and tool_usage) on a goroutine
// of its own, and the calls that arrive meanwhile are held in a small buffer and counted once when
// the seed is done. The API reads a ledger through BudgetSnapshot and never creates or stores one.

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

// budgetLogWindow is how long a rate-limited line stays quiet after it was printed. A variable so
// tests can shorten it.
var budgetLogWindow = time.Minute

// budgetLimiter prints a line at most once per budgetLogWindow for each key. A key is an error
// class, not a task, so a database that is down for every task logs one line, not one per request.
// The next line of a key says how many were left out. The zero value is usable.
type budgetLimiter struct {
	mu      sync.Mutex
	last    map[string]time.Time
	skipped map[string]int
	logf    func(format string, args ...any) // nil: the standard logger
	now     func() time.Time                 // nil: time.Now
}

func (l *budgetLimiter) printf(key, format string, args ...any) {
	l.mu.Lock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if last, ok := l.last[key]; ok && now.Sub(last) < budgetLogWindow {
		l.skipped[key]++
		l.mu.Unlock()
		return
	}
	if l.last == nil {
		l.last, l.skipped = map[string]time.Time{}, map[string]int{}
	}
	l.last[key] = now
	n := l.skipped[key]
	delete(l.skipped, key)
	logf := l.logf
	l.mu.Unlock()
	line := fmt.Sprintf(format, args...)
	if n > 0 {
		line += fmt.Sprintf(" (%d similar lines suppressed)", n)
	}
	if logf == nil {
		logf = log.Printf
	}
	logf("%s", line)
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
		warnLimitsAtReserveFloor(cfg, w)
	}
	return cfg
}

// warnLimitsAtReserveFloor says once per variable that a limit is at or below its reserve floor: such
// a limit has no wrap-up line, only the stop line.
func warnLimitsAtReserveFloor(cfg budgetConfig, w *budgetWarner) {
	task, intent := budget.Reserve(cfg.Task), budget.Reserve(cfg.Intent)
	for _, l := range []struct {
		env            string
		limit, reserve int64
	}{
		{envTaskTokens, cfg.Task.Tokens, task.Tokens},
		{envTaskTurns, cfg.Task.LLMCalls, task.LLMCalls},
		{envTaskToolCalls, cfg.Task.ToolCalls, task.ToolCalls},
		{envIntentTokens, cfg.Intent.Tokens, intent.Tokens},
		{envIntentTurns, cfg.Intent.LLMCalls, intent.LLMCalls},
		{envIntentToolCalls, cfg.Intent.ToolCalls, intent.ToolCalls},
	} {
		if l.limit != math.MaxInt64 && l.limit <= l.reserve {
			w.once("floor:"+l.env, "[budget] %s=%d is at or below its reserve floor %d: only the stop line is recorded, no wrap-up line", l.env, l.limit, l.reserve)
		}
	}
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

	limiter budgetLimiter // rate-limited failure lines, keyed by error class

	snapshots   budgetSnapshotCache        // one-shot snapshots of tasks without a ledger
	snapFlight  budgetFlight[*budgetEntry] // one seed at a time per such task
	prices      budgetPriceCache           // profile prices, read at most once per budgetPriceTTL
	priceFlight budgetFlight[struct{}]     // one price read at a time

	wired         atomic.Bool  // wireBudget ran
	runBeforeWire atomic.Int64 // runs started before the hooks were installed

	// Seams for tests; nil means the engine's database and the process environment.
	getenv     func(string) string
	warner     *budgetWarner
	logf       func(format string, args ...any) // crossing lines; nil: the standard logger
	loadSeed   func(ctx context.Context, taskID string, hooked func() []db.UsageKey) (db.BudgetSeed, error)
	loadPrices func(ctx context.Context) (map[string]budget.Prices, error)
	rank       func(*budgetEntry) int // eviction rank of a ledger; nil means the default
}

// budgetPendingMax bounds the calls an entry holds while its seed runs.
const budgetPendingMax = 256

// budgetEvent is one hooked call held until its entry is seeded.
type budgetEvent struct {
	at      time.Time
	intent  int64
	round   int
	profile string
	usage   budget.Usage
	isUsage bool        // an LLM call; otherwise a tool call
	key     db.UsageKey // the llm_usage row this call will insert; zero when it has no call id
}

// budgetEntry is one task's ledger. Until the seed is done the hooks do not touch the ledger: they
// append to pending (bounded), and the seed goroutine folds pending into the ledger after seeding it
// and then seals the entry, so a call is counted once, after the seed. ready is closed when that is
// finished; readers of the entry (the API) wait for it.
type budgetEntry struct {
	taskID string
	ledger *budget.Ledger
	ready  chan struct{}
	used   uint64 // LRU position, guarded by budgetState.mu

	pendMu  sync.Mutex
	pending []budgetEvent // guarded by pendMu; calls hooked before the entry was sealed
	sealed  bool          // guarded by pendMu; later calls go straight to the ledger
	lost    int           // guarded by pendMu; calls dropped because pending was full

	// Written before ready is closed, read only after it.
	source         string
	rehydrateError bool
	seededRows     bool

	pricesStale atomic.Bool
}

func (e *Engine) newBudgetEntry(taskID string) *budgetEntry {
	cfg := e.budget.config()
	return &budgetEntry{
		taskID: taskID,
		ledger: budget.NewLedger(cfg.Task, cfg.Intent),
		ready:  make(chan struct{}),
		source: budgetSourceLiveOnly,
	}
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

// budgetEntryFor returns the ledger entry of a task, creating it on first use; creator is true for
// the caller that created it, which must record its own call (if it has one) and then start the
// seed with budgetStartSeed. It returns nil in mode off and for a task that does not exist. It
// never waits for a seed.
func (e *Engine) budgetEntryFor(taskID string) (ent *budgetEntry, creator bool) {
	b := &e.budget
	if b.config().Off || !e.budgetTaskLive(taskID) {
		return nil, false
	}
	ent, creator, ev := e.budgetAttach(taskID)
	if ev.running {
		// Logged after the map lock is released, so a slow log cannot hold it.
		b.limiter.printf("evict", "[budget] ledger map full (%d): evicted the ledger of task %s while it was running; its totals are rebuilt from the recorded rows on its next call", budgetMaxLedgers, ev.taskID)
	}
	return ent, creator
}

// budgetAttach finds or creates the entry of a task under the map lock, which is released on every
// path, a panic in the eviction included. creator is true for the caller that created the entry
// and must seed it. The task is checked again under the lock when an entry is created: a task
// forgotten after the first check (archive, delete) is evicted under this same lock, so either the
// new entry is evicted with it or no entry is made.
func (e *Engine) budgetAttach(taskID string) (ent *budgetEntry, creator bool, ev budgetEviction) {
	b := &e.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	ent = b.ledgers[taskID]
	if ent == nil {
		if !e.budgetTaskLive(taskID) {
			return nil, false, ev
		}
		creator = true
		if b.ledgers == nil {
			b.ledgers = map[string]*budgetEntry{}
		}
		if len(b.ledgers) >= budgetMaxLedgers {
			ev = e.budgetEvictOneLocked()
		}
		ent = e.newBudgetEntry(taskID)
		b.ledgers[taskID] = ent
	}
	b.tick++
	ent.used = b.tick
	return ent, creator, ev
}

// budgetEviction describes the ledger budgetEvictOneLocked removed. running is true when it
// belonged to a task that was still running (or still being seeded): the one case worth a log line.
type budgetEviction struct {
	taskID  string
	running bool
}

// budgetEvictOneLocked removes the least recently updated ledger of a task that is gone, else of
// a terminal task, else of any task; a ledger still being seeded is the last choice. Eviction
// loses only what the restart table lists as reset: the next call rebuilds from llm_usage.
func (e *Engine) budgetEvictOneLocked() budgetEviction {
	b := &e.budget
	rank := b.rank
	if rank == nil {
		rank = func(ent *budgetEntry) int {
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
	}
	var victim *budgetEntry
	victimRank := 0
	for _, ent := range b.ledgers {
		r := rank(ent)
		if victim == nil || r < victimRank || (r == victimRank && ent.used < victim.used) {
			victim, victimRank = ent, r
		}
	}
	if victim == nil {
		return budgetEviction{}
	}
	delete(b.ledgers, victim.taskID)
	return budgetEviction{taskID: victim.taskID, running: victimRank >= 2}
}

// budgetEvict drops the ledger of a task (task deleted or archived: nothing could rebuild it).
func (e *Engine) budgetEvict(taskID string) {
	e.budget.mu.Lock()
	delete(e.budget.ledgers, taskID)
	e.budget.mu.Unlock()
	e.budget.snapshots.drop(taskID)
}

// budgetStartSeed seeds the ledger of a new entry and folds in the calls hooked meanwhile, then
// closes ent.ready. With nothing to read from (no database) it runs inline: that is no I/O. Otherwise
// it runs on its own goroutine, so no hook call waits for the database.
func (e *Engine) budgetStartSeed(ent *budgetEntry) {
	if e.budget.loadSeed == nil && (e.m == nil || e.m.pg == nil) {
		e.budgetSeedAndFold(ent)
		return
	}
	go e.budgetSeedAndFold(ent)
}

func (e *Engine) budgetSeedAndFold(ent *budgetEntry) {
	defer close(ent.ready)
	inSeed := e.budgetSeed(context.Background(), ent, true, ent.hookedKeys)
	e.budgetFold(ent, inSeed)
}

// hookedKeys lists the llm_usage rows of the calls held so far. The seed asks for it after it read
// its aggregates: a held call whose row is in them is counted by the seed, not again by the fold.
func (ent *budgetEntry) hookedKeys() []db.UsageKey {
	ent.pendMu.Lock()
	defer ent.pendMu.Unlock()
	keys := make([]db.UsageKey, 0, len(ent.pending))
	for _, ev := range ent.pending {
		if ev.isUsage && ev.key != (db.UsageKey{}) {
			keys = append(keys, ev.key)
		}
	}
	return keys
}

// budgetFold counts the held calls into the ledger in the order they were hooked, except the LLM
// calls the seed already counted, then seals the entry. A call hooked while the fold runs is picked
// up by the loop; once pending is empty under the lock the entry is sealed and later calls bypass it.
func (e *Engine) budgetFold(ent *budgetEntry, inSeed map[db.UsageKey]struct{}) {
	defer func() {
		if r := recover(); r != nil {
			ent.rehydrateError = true
			ent.pendMu.Lock()
			ent.sealed, ent.pending = true, nil
			ent.pendMu.Unlock()
			e.budget.limiter.printf("fold:panic", "[budget] task %s counting the calls made during the seed failed: %s", ent.taskID, budget.PanicSummary(r))
		}
	}()
	for {
		ent.pendMu.Lock()
		batch := ent.pending
		ent.pending = nil
		if len(batch) == 0 {
			ent.sealed = true
			lost := ent.lost
			ent.pendMu.Unlock()
			if lost > 0 {
				ent.rehydrateError = true // the totals miss those calls
				e.budget.limiter.printf("pending:full", "[budget] task %s %d call(s) not counted: they arrived while the seed ran and the buffer was full", ent.taskID, lost)
			}
			e.budgetLogCrossings(ent)
			return
		}
		ent.pendMu.Unlock()
		for _, ev := range batch {
			if _, counted := inSeed[ev.key]; ev.isUsage && counted {
				continue
			}
			e.budgetApply(ent, ev)
		}
	}
}

// budgetRecord counts one hooked call: into the pending buffer while the entry is being seeded,
// else straight into the ledger. It never waits for I/O.
func (e *Engine) budgetRecord(ent *budgetEntry, ev budgetEvent) {
	ent.pendMu.Lock()
	if !ent.sealed {
		if len(ent.pending) < budgetPendingMax {
			ent.pending = append(ent.pending, ev)
		} else {
			ent.lost++
		}
		ent.pendMu.Unlock()
		return
	}
	ent.pendMu.Unlock()
	e.budgetApply(ent, ev)
	e.budgetLogCrossings(ent)
}

func (e *Engine) budgetApply(ent *budgetEntry, ev budgetEvent) {
	if !ev.isUsage {
		ent.ledger.AddToolCall(ev.at, ev.intent, ev.round)
		return
	}
	if err := ent.ledger.AddUsage(ev.at, ev.intent, ev.round, ev.profile, ev.usage); err != nil {
		class := budgetErrClass(err)
		e.budget.limiter.printf("rejected:"+class, "[budget] task %s usage row not counted: %s", ent.taskID, class)
	}
}

// budgetSeed builds the ledger of ent from the persisted rows. A failure leaves an empty ledger that
// is metered live only, flagged rehydrate_error; it is logged (once per window and class) as a
// SQLSTATE or a class word, never with the error text. A panic is contained the same way. verbose
// is false for a one-shot snapshot, which must not log the seeded crossings again. hooked, if not
// nil, is the fence of the seed (see db.TaskBudgetSeedFenced); the returned set names the hooked
// calls whose rows the seed counted.
func (e *Engine) budgetSeed(ctx context.Context, ent *budgetEntry, verbose bool, hooked func() []db.UsageKey) (inSeed map[db.UsageKey]struct{}) {
	b := &e.budget
	defer func() {
		if r := recover(); r != nil {
			ent.rehydrateError = true
			ent.source = budgetSourceLiveOnly
			inSeed = nil
			b.limiter.printf("rehydrate:panic", "[budget] task %s rehydration failed: panic", ent.taskID)
		}
	}()

	ctx, cancel := context.WithTimeout(ctx, budgetSeedTimeout)
	defer cancel()
	seed, err := e.budgetLoadSeed(ctx, ent.taskID, hooked)
	if errors.Is(err, errBudgetNoDatabase) {
		return nil // nothing to read from: live only, and not an error
	}
	if errors.Is(err, context.Canceled) {
		// Not a database failure: every request waiting for this one-shot seed went away.
		ent.rehydrateError = true
		return nil
	}
	if err != nil {
		// The failure is final for this ledger: it stays live_only with rehydrate_error for its life
		// (until it is evicted or the process restarts), even if the database is back a second
		// later. Retrying would need a second, later fold of a seed into live counts, and the
		// snapshot flag tells the reader that the totals miss what was spent before.
		ent.rehydrateError = true
		class := budgetErrClass(err)
		b.limiter.printf("rehydrate:"+class, "[budget] task %s rehydration failed: %s", ent.taskID, class)
		return nil
	}
	prices, stale, perr := e.budgetPrices(ctx)
	if perr != nil {
		stale = true // the request or the seed ended while the prices were read
	}
	ent.pricesStale.Store(stale)
	if prices != nil {
		ent.ledger.SetPrices(prices)
	}
	if err := ent.ledger.Seed(seed.Rows, seed.ToolCalls); err != nil {
		ent.rehydrateError = true // final for this ledger, like a failed query above
		class := budgetErrClass(err)
		b.limiter.printf("rehydrate:"+class, "[budget] task %s rehydration failed: %s", ent.taskID, class)
		return nil
	}
	ent.source = budgetSourceRehydrated
	ent.seededRows = len(seed.Rows) > 0 || len(seed.ToolCalls) > 0
	// Crossings already passed by the seeded spend carry no time and are not logged one by one.
	fresh, dropped := ent.ledger.TakeCrossings()
	if n := len(fresh) + dropped; n > 0 && verbose {
		log.Printf("[budget] task %s rehydrated with %d crossing(s) already passed (observe)", ent.taskID, n)
	}
	return seed.InSeed
}

func (e *Engine) budgetLoadSeed(ctx context.Context, taskID string, hooked func() []db.UsageKey) (db.BudgetSeed, error) {
	if f := e.budget.loadSeed; f != nil {
		return f(ctx, taskID, hooked)
	}
	if e.m == nil || e.m.pg == nil {
		return db.BudgetSeed{}, errBudgetNoDatabase
	}
	return e.m.pg.TaskBudgetSeedFenced(ctx, taskID, hooked)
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
// into the ledger of its task. It never waits for I/O. The row is hooked before its insert, so
// the seed of a ledger created by this very call does not hold it yet; if the seed does read it
// (the insert can land before the seed's snapshot) the fence in the seed says so and the call is
// counted once, by the seed.
func (e *Engine) budgetOnUsage(u db.LLMUsage) {
	ent, creator := e.budgetEntryFor(u.TaskID)
	if ent == nil {
		return
	}
	if creator {
		defer e.budgetStartSeed(ent) // after this call is recorded, and even if recording panics
	}
	round := 0
	if u.Worker == "planner" {
		// llm_usage.round_no is the call ordinal of a session, not the planner round: the round
		// is the engine's counter. Other lanes are metered at round 0 (no planner round).
		if v, ok := e.plannerRound.Load(u.TaskID); ok {
			round, _ = v.(int)
		}
	}
	e.budgetRecord(ent, budgetEvent{
		at:      time.Now(),
		intent:  u.IntentID,
		round:   round,
		profile: u.ProfileName,
		isUsage: true,
		key:     db.UsageKey{CallID: u.CallID, Attempt: u.Attempt},
		usage: budget.Usage{
			Input:      int64(u.InputTokens),
			Output:     int64(u.OutputTokens),
			CacheRead:  int64(u.CacheRead),
			CacheWrite: int64(u.CacheWrite),
			Latency:    time.Duration(u.LatencyMs) * time.Millisecond,
		},
	})
}

// budgetOnToolCall is the tool call hook: one tool call of a task run, counted by task and intent.
// A tool call has no identity in the persisted rows: if one that is hooked while the seed runs
// also finishes and is stored before the seed's snapshot, it is counted twice. The tool figure is
// a documented lower bound and this window is the length of one seed query.
func (e *Engine) budgetOnToolCall(ri agent.RunInfo, _ string) {
	ent, creator := e.budgetEntryFor(strconv.FormatInt(ri.TaskID, 10))
	if ent == nil {
		return
	}
	if creator {
		defer e.budgetStartSeed(ent) // after this call is recorded, and even if recording panics
	}
	e.budgetRecord(ent, budgetEvent{at: time.Now(), intent: ri.IntentID})
}

// budgetLogCrossings logs every crossing recorded since the last call, once, numbers only.
// Observe mode: a crossing changes nothing but the log.
func (e *Engine) budgetLogCrossings(ent *budgetEntry) {
	logf := e.budget.logf
	if logf == nil {
		logf = log.Printf
	}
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
		logf("[budget] %s %s: %s %s/%s (observe)", who, verb, c.Dimension, budgetNum(c.Spent), budgetNum(c.Line))
	}
	if dropped > 0 {
		logf("[budget] task %s %d crossing(s) not recorded: the record is full", ent.taskID, dropped)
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
	if ent, creator := e.budgetEntryFor(taskID); creator {
		e.budgetStartSeed(ent)
	}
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

// BudgetSnapshot returns the ledger of a task with no deadline of its own; see BudgetSnapshotContext.
func (e *Engine) BudgetSnapshot(taskID string) (BudgetSnapshot, bool) {
	snap, ok, _ := e.BudgetSnapshotContext(context.Background(), taskID)
	return snap, ok
}

// BudgetSnapshotContext returns the ledger of a task. ok is false for a task that does not exist or
// is being deleted, and nothing is allocated for it. A task without a ledger of its own (never
// metered in this process, or evicted) gets a one-shot snapshot computed from the seed queries
// with Source "snapshot"; it is not stored in the ledger map, so no request can grow it. The
// one-shot is shared: concurrent reads of one task run one seed, and its result is reused for
// budgetSnapshotTTL. Costs follow the profile prices as of at most budgetPriceTTL ago. The error is
// that of ctx, which also ends the reads this request is the last one waiting for.
func (e *Engine) BudgetSnapshotContext(ctx context.Context, taskID string) (BudgetSnapshot, bool, error) {
	if !e.budgetTaskLive(taskID) {
		return BudgetSnapshot{}, false, nil
	}
	cfg := e.budget.config()
	out := BudgetSnapshot{Mode: cfg.modeName(), Since: budgetProcessStart}
	if cfg.Off {
		return out, true, nil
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
		select {
		case <-ent.ready:
		case <-ctx.Done():
			return BudgetSnapshot{}, false, context.Cause(ctx)
		}
		out.Source = ent.source
		if err := e.budgetRefreshPrices(ctx, ent); err != nil {
			return BudgetSnapshot{}, false, err
		}
	} else {
		// One-shot: the seed reads the prices as well, so no refresh. The entry is never stored.
		var err error
		if ent, err = e.budgetOneShot(ctx, taskID); err != nil {
			return BudgetSnapshot{}, false, err
		}
		out.Source = budgetSourceSnapshot
	}
	out.RehydrateError = ent.rehydrateError
	out.ToolCallsPartial = ent.rehydrateError || ent.seededRows
	out.PricesStale = ent.pricesStale.Load()
	out.Ledger = ent.ledger.Snapshot()
	return out, true, nil
}

// budgetOneShot returns the finished one-shot entry of a task without a ledger: a recent one, else
// the result of a seed shared with every concurrent caller.
func (e *Engine) budgetOneShot(ctx context.Context, taskID string) (*budgetEntry, error) {
	b := &e.budget
	if ent := b.snapshots.get(taskID); ent != nil {
		return ent, nil
	}
	ent, err := b.snapFlight.do(ctx, taskID, func(c context.Context) *budgetEntry {
		ent := e.newBudgetEntry(taskID)
		e.budgetSeed(c, ent, false, nil)
		close(ent.ready)
		return ent
	})
	if err != nil {
		return nil, err
	}
	b.snapshots.put(taskID, ent)
	return ent, nil
}

// budgetPriceCache is the engine's copy of the profile prices. The zero value has none.
type budgetPriceCache struct {
	mu     sync.Mutex
	at     time.Time // of the last read attempt, successful or not
	prices map[string]budget.Prices
	stale  bool // the last read failed: prices (if any) are older
}

func (c *budgetPriceCache) fresh() (map[string]budget.Prices, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) >= budgetPriceTTL {
		return nil, false, false
	}
	return c.prices, c.stale, true
}

// budgetPrices returns the profile prices. They are read from the database at most once per
// budgetPriceTTL for the whole engine, and concurrent callers share one read. A failed read keeps
// the last prices and reports stale; no database is neither prices nor stale. The error is the
// caller's context ending.
func (e *Engine) budgetPrices(ctx context.Context) (prices map[string]budget.Prices, stale bool, err error) {
	pc := &e.budget.prices
	if p, st, ok := pc.fresh(); ok {
		return p, st, nil
	}
	if _, err := e.budget.priceFlight.do(ctx, "prices", func(c context.Context) struct{} {
		e.budgetReadPrices(c)
		return struct{}{}
	}); err != nil {
		return nil, false, err
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.prices, pc.stale, nil
}

func (e *Engine) budgetReadPrices(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, budgetSeedTimeout)
	defer cancel()
	prices, err := e.budgetLoadPrices(ctx)
	pc := &e.budget.prices
	pc.mu.Lock()
	defer pc.mu.Unlock()
	switch {
	case errors.Is(err, errBudgetNoDatabase):
		pc.prices, pc.stale = nil, false
	case err != nil && errors.Is(err, context.Canceled):
		return // every caller left: not a failure of the database, and nothing to remember
	case err != nil:
		pc.stale = true
		class := budgetErrClass(err)
		e.budget.limiter.printf("prices:"+class, "[budget] profile prices unavailable: %s", class)
	default:
		pc.prices, pc.stale = prices, false
	}
	pc.at = time.Now()
}

// budgetRefreshPrices applies the current profile prices to a live ledger so a price change shows
// in a later read. A failure keeps the last prices and flags the snapshot.
func (e *Engine) budgetRefreshPrices(ctx context.Context, ent *budgetEntry) error {
	prices, stale, err := e.budgetPrices(ctx)
	if err != nil {
		return err
	}
	if prices != nil {
		ent.ledger.SetPrices(prices)
	}
	ent.pricesStale.Store(stale)
	return nil
}
