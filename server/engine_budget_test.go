package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"iter"
	"log"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/budget"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmrec"
)

// ---- helpers --------------------------------------------------------------------------------

type budgetEnv map[string]string

func (e budgetEnv) get(k string) string { return e[k] }

// budgetWarnings collects what a budgetWarner would have logged.
type budgetWarnings struct {
	mu    sync.Mutex
	lines []string
}

func (w *budgetWarnings) warner() *budgetWarner {
	return &budgetWarner{logf: func(format string, args ...any) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.lines = append(w.lines, fmt.Sprintf(format, args...))
	}}
}

func (w *budgetWarnings) all() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.lines...)
}

// captureBudgetLog redirects the standard logger. The returned function restores it and returns
// what was logged; nothing is read while the buffer can still be written to.
func captureBudgetLog(t *testing.T) func() string {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	restored := false
	t.Cleanup(func() {
		if !restored {
			log.SetOutput(orig)
		}
	})
	return func() string {
		restored = true
		log.SetOutput(orig)
		return buf.String()
	}
}

func countLines(text, substr string) int {
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

// newBudgetUnitEngine builds an engine over a manager that holds the given tasks and no database.
func newBudgetUnitEngine(env budgetEnv, tasks ...*Task) (*Engine, *budgetWarnings) {
	m := &Manager{tasks: map[string]*Task{}}
	for _, tk := range tasks {
		m.tasks[tk.ID] = tk
	}
	e := NewEngine(m)
	warns := &budgetWarnings{}
	e.budget.getenv = env.get
	e.budget.warner = warns.warner()
	return e, warns
}

func runningTasks(ids ...string) []*Task {
	out := make([]*Task, 0, len(ids))
	for _, id := range ids {
		out = append(out, &Task{ID: id, Status: "running"})
	}
	return out
}

func usageRow(task string, intent int64, in, out int) db.LLMUsage {
	return db.LLMUsage{TaskID: task, IntentID: intent, Worker: "worker", ProfileName: "p", InputTokens: in, OutputTokens: out, LatencyMs: 3}
}

func (e *Engine) budgetLedgerCount() int {
	e.budget.mu.Lock()
	defer e.budget.mu.Unlock()
	return len(e.budget.ledgers)
}

// budgetSettle waits until every ledger of the engine has finished seeding.
func (e *Engine) budgetSettle() {
	e.budget.mu.Lock()
	ents := make([]*budgetEntry, 0, len(e.budget.ledgers))
	for _, ent := range e.budget.ledgers {
		ents = append(ents, ent)
	}
	e.budget.mu.Unlock()
	for _, ent := range ents {
		<-ent.ready
	}
}

func (e *Engine) budgetHasLedger(taskID string) bool {
	e.budget.mu.Lock()
	defer e.budget.mu.Unlock()
	_, ok := e.budget.ledgers[taskID]
	return ok
}

// ---- AC2: mode and limits ------------------------------------------------------------------

func TestBudgetModeTable(t *testing.T) {
	const enforce = "[budget] ARTEX_BUDGET=%s requests enforcement, which this build does not implement; observing only"
	const accepted = "[budget] ARTEX_BUDGET is not one of observe, off, 0, false, no, enforce, 1, true, on, yes; observing only"
	cases := []struct {
		value string
		off   bool
		warn  string // the one warning expected, "" for none
	}{
		{"", false, ""},
		{"observe", false, ""},
		{"  Observe\t", false, ""},
		{"off", true, ""},
		{"0", true, ""},
		{"false", true, ""},
		{" NO ", true, ""},
		{"enforce", false, fmt.Sprintf(enforce, "enforce")},
		{"1", false, fmt.Sprintf(enforce, "1")},
		{"true", false, fmt.Sprintf(enforce, "true")},
		{"ON", false, fmt.Sprintf(enforce, "on")},
		{"yes", false, fmt.Sprintf(enforce, "yes")},
		{"banana-SECRET", false, accepted},
	}
	for _, c := range cases {
		t.Run(strconv.Quote(c.value), func(t *testing.T) {
			warns := &budgetWarnings{}
			w := warns.warner()
			env := budgetEnv{"ARTEX_BUDGET": c.value}
			for range 3 { // the warning is once per process, however often the mode is read
				cfg := readBudgetConfig(env.get, w)
				if cfg.Off != c.off {
					t.Fatalf("off = %v, want %v", cfg.Off, c.off)
				}
			}
			got := warns.all()
			if c.warn == "" {
				if len(got) != 0 {
					t.Fatalf("warnings %q, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0] != c.warn {
				t.Fatalf("warnings %q, want exactly %q", got, c.warn)
			}
			if strings.Contains(got[0], "SECRET") {
				t.Fatalf("an unknown value must not be echoed: %q", got[0])
			}
		})
	}
	t.Run("an engine reads the mode where its ledgers are created", func(t *testing.T) {
		e, _ := newBudgetUnitEngine(budgetEnv{"ARTEX_BUDGET": "off"}, runningTasks("1")...)
		if !e.budget.config().Off {
			t.Fatal("ARTEX_BUDGET=off was not read")
		}
	})
}

func TestBudgetLimitParsing(t *testing.T) {
	unlimited := budget.Unlimited
	t.Run("unset and zero are unlimited and silent", func(t *testing.T) {
		for _, env := range []budgetEnv{
			{},
			{"ARTEX_TASK_BUDGET_TOKENS": "0", "ARTEX_TASK_BUDGET_TURNS": " 0 ", "ARTEX_INTENT_BUDGET_TOKENS": "", "ARTEX_TASK_BUDGET_COST_EUR": "0", "ARTEX_TASK_BUDGET_TOOL_CALLS": "0"},
		} {
			warns := &budgetWarnings{}
			cfg := readBudgetConfig(env.get, warns.warner())
			if cfg.Task != unlimited || cfg.Intent != unlimited {
				t.Fatalf("limits = %+v / %+v, want unlimited", cfg.Task, cfg.Intent)
			}
			if got := warns.all(); len(got) != 0 {
				t.Fatalf("warnings %q, want none", got)
			}
		}
	})

	t.Run("valid values, one info line per process", func(t *testing.T) {
		env := budgetEnv{
			"ARTEX_TASK_BUDGET_TOKENS": "100000", "ARTEX_TASK_BUDGET_TURNS": "20", "ARTEX_TASK_BUDGET_TOOL_CALLS": "40", "ARTEX_TASK_BUDGET_COST_EUR": "1.5",
			"ARTEX_INTENT_BUDGET_TOKENS": " 30000 ", "ARTEX_INTENT_BUDGET_TURNS": "5", "ARTEX_INTENT_BUDGET_TOOL_CALLS": "9",
		}
		warns := &budgetWarnings{}
		w := warns.warner()
		var cfg budgetConfig
		for range 3 {
			cfg = readBudgetConfig(env.get, w)
		}
		wantTask := budget.Limits{Tokens: 100000, LLMCalls: 20, ToolCalls: 40, CostEUR: 1.5}
		wantIntent := budget.Limits{Tokens: 30000, LLMCalls: 5, ToolCalls: 9, CostEUR: math.Inf(1)}
		if cfg.Task != wantTask || cfg.Intent != wantIntent {
			t.Fatalf("limits = %+v / %+v", cfg.Task, cfg.Intent)
		}
		got := warns.all()
		if len(got) != 1 || !strings.Contains(got[0], "observed, not enforced") || !strings.Contains(got[0], "task tokens=100000") || !strings.Contains(got[0], "intent tool_calls=9") {
			t.Fatalf("info lines %q", got)
		}
	})

	t.Run("a limit at or below its reserve floor warns once", func(t *testing.T) {
		env := budgetEnv{
			"ARTEX_TASK_BUDGET_TURNS": "2", "ARTEX_TASK_BUDGET_TOKENS": "20000", "ARTEX_INTENT_BUDGET_TOOL_CALLS": "1",
			"ARTEX_TASK_BUDGET_TOOL_CALLS": "3", "ARTEX_INTENT_BUDGET_TURNS": "20001", "ARTEX_TASK_BUDGET_COST_EUR": "0.01",
		}
		warns := &budgetWarnings{}
		w := warns.warner()
		for range 3 {
			readBudgetConfig(env.get, w)
		}
		var floors []string
		for _, line := range warns.all() {
			if strings.Contains(line, "reserve floor") {
				floors = append(floors, line)
			}
		}
		want := []string{
			"[budget] ARTEX_TASK_BUDGET_TOKENS=20000 is at or below its reserve floor 20000: only the stop line is recorded, no wrap-up line",
			"[budget] ARTEX_TASK_BUDGET_TURNS=2 is at or below its reserve floor 2: only the stop line is recorded, no wrap-up line",
			"[budget] ARTEX_INTENT_BUDGET_TOOL_CALLS=1 is at or below its reserve floor 2: only the stop line is recorded, no wrap-up line",
		}
		slices.Sort(floors)
		slices.Sort(want)
		if !slices.Equal(floors, want) {
			t.Fatalf("floor warnings\n got %q\nwant %q", floors, want)
		}
	})

	t.Run("an invalid value is unlimited and warns once without the value", func(t *testing.T) {
		names := []string{"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS", "ARTEX_TASK_BUDGET_TOOL_CALLS", "ARTEX_INTENT_BUDGET_TOOL_CALLS"}
		for _, bad := range []string{"abc-SECRET", "-5", "1.5", "99999999999999999999"} {
			env := budgetEnv{}
			for _, n := range names {
				env[n] = bad
			}
			warns := &budgetWarnings{}
			w := warns.warner()
			var cfg budgetConfig
			for range 2 {
				cfg = readBudgetConfig(env.get, w)
			}
			if cfg.Task != unlimited || cfg.Intent != unlimited {
				t.Fatalf("%q: limits = %+v / %+v, want unlimited", bad, cfg.Task, cfg.Intent)
			}
			got := warns.all()
			if len(got) != len(names) {
				t.Fatalf("%q: %d warnings, want one per variable (%d): %q", bad, len(got), len(names), got)
			}
			for _, line := range got {
				if strings.Contains(line, "SECRET") || strings.Contains(line, bad) {
					t.Fatalf("a warning echoes the value %q: %s", bad, line)
				}
			}
		}
		for _, bad := range []string{"NaN", "Inf", "-1", "x"} {
			warns := &budgetWarnings{}
			cfg := readBudgetConfig(budgetEnv{"ARTEX_TASK_BUDGET_COST_EUR": bad}.get, warns.warner())
			if !math.IsInf(cfg.Task.CostEUR, 1) || len(warns.all()) != 1 {
				t.Fatalf("cost %q: %+v, warnings %q", bad, cfg.Task, warns.all())
			}
		}
	})
}

// ---- AC13b: a bounded map no request can grow -----------------------------------------------

func TestBudgetLedgerMapIsBounded(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strconv.Itoa(i + 1)
		}
		return out
	}
	t.Run("a terminal task is evicted before a more recent one", func(t *testing.T) {
		tasks := runningTasks(ids(budgetMaxLedgers + 1)...)
		tasks[6].Status = "done" // task 7
		e, _ := newBudgetUnitEngine(budgetEnv{}, tasks...)
		for i := 1; i <= budgetMaxLedgers; i++ {
			e.budgetOnUsage(usageRow(strconv.Itoa(i), 0, 10, 1))
		}
		e.budgetOnUsage(usageRow("7", 0, 10, 1)) // the terminal task is the most recently updated
		e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+1), 0, 10, 1))
		if n := e.budgetLedgerCount(); n != budgetMaxLedgers {
			t.Fatalf("ledgers = %d, want %d", n, budgetMaxLedgers)
		}
		if e.budgetHasLedger("7") {
			t.Fatal("the terminal task's ledger survived")
		}
		if !e.budgetHasLedger("1") || !e.budgetHasLedger(strconv.Itoa(budgetMaxLedgers+1)) {
			t.Fatal("a running task's ledger was evicted while a terminal one existed")
		}
	})

	t.Run("least recently updated when no task is terminal", func(t *testing.T) {
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks(ids(budgetMaxLedgers+1)...)...)
		for i := 1; i <= budgetMaxLedgers; i++ {
			e.budgetOnUsage(usageRow(strconv.Itoa(i), 0, 10, 1))
		}
		e.budgetOnUsage(usageRow("1", 0, 10, 1)) // 1 is now recent, 2 is the oldest
		e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+1), 0, 10, 1))
		if n := e.budgetLedgerCount(); n != budgetMaxLedgers {
			t.Fatalf("ledgers = %d, want %d", n, budgetMaxLedgers)
		}
		if e.budgetHasLedger("2") || !e.budgetHasLedger("1") {
			t.Fatalf("eviction order: has 1 = %v, has 2 = %v", e.budgetHasLedger("1"), e.budgetHasLedger("2"))
		}
	})

	t.Run("a task that no longer exists goes first", func(t *testing.T) {
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks(ids(budgetMaxLedgers+1)...)...)
		for i := 1; i <= budgetMaxLedgers; i++ {
			e.budgetOnUsage(usageRow(strconv.Itoa(i), 0, 10, 1))
		}
		e.m.mu.Lock()
		delete(e.m.tasks, "300")
		e.m.mu.Unlock()
		e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+1), 0, 10, 1))
		if e.budgetHasLedger("300") || !e.budgetHasLedger("1") {
			t.Fatal("the ledger of the removed task should have been evicted first")
		}
	})

	t.Run("requests create nothing", func(t *testing.T) {
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1", "2", "3")...)
		for i := 0; i < 1000; i++ {
			if _, ok := e.BudgetSnapshot("unknown-" + strconv.Itoa(i)); ok {
				t.Fatal("an unknown task got a snapshot")
			}
		}
		if n := e.budgetLedgerCount(); n != 0 {
			t.Fatalf("1000 requests for unknown ids left %d ledgers", n)
		}
		for i := 0; i < 1000; i++ {
			snap, ok := e.BudgetSnapshot(strconv.Itoa(i%3 + 1))
			if !ok || snap.Source != budgetSourceSnapshot || snap.Mode != budgetModeObserve {
				t.Fatalf("existing task that never ran: ok=%v source=%q mode=%q", ok, snap.Source, snap.Mode)
			}
		}
		if n := e.budgetLedgerCount(); n != 0 {
			t.Fatalf("1000 requests for tasks that never ran left %d ledgers", n)
		}
	})

	t.Run("delete and archive remove the ledger", func(t *testing.T) {
		// Both paths end in StopTask.
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1", "2")...)
		e.budgetOnUsage(usageRow("1", 0, 10, 1))
		e.budgetOnUsage(usageRow("2", 0, 10, 1))
		e.StopTask("1")
		if e.budgetHasLedger("1") || !e.budgetHasLedger("2") {
			t.Fatalf("StopTask: has 1 = %v, has 2 = %v", e.budgetHasLedger("1"), e.budgetHasLedger("2"))
		}
	})

	t.Run("a call for a task that does not exist or is being deleted creates nothing", func(t *testing.T) {
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		e.budgetOnUsage(usageRow("999", 0, 10, 1))
		e.budgetOnToolCall(agent.RunInfo{TaskID: 999}, "Bash")
		e.deleting.Store("1", true)
		e.budgetOnUsage(usageRow("1", 0, 10, 1))
		if n := e.budgetLedgerCount(); n != 0 {
			t.Fatalf("ledgers = %d, want 0", n)
		}
	})
}

func TestBudgetEvictionPanicLeavesTheMutexUsable(t *testing.T) {
	ids := make([]string, budgetMaxLedgers+1)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
	}
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks(ids...)...)
	for i := 1; i <= budgetMaxLedgers; i++ {
		e.budgetOnUsage(usageRow(strconv.Itoa(i), 0, 10, 1))
	}
	e.budget.rank = func(*budgetEntry) int { panic("rank failed") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic of the rank function was swallowed")
			}
		}()
		e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+1), 0, 10, 1)) // at the cap: evicts, ranks, panics
	}()
	if !e.budget.mu.TryLock() {
		t.Fatal("a panic while evicting left the ledger map locked")
	}
	e.budget.mu.Unlock()
	e.budget.rank = nil
	e.budgetOnUsage(usageRow("1", 0, 10, 1)) // an existing ledger is still served
	if snap, ok := e.BudgetSnapshot("1"); !ok || snap.Ledger.Task.LLMCalls != 2 {
		t.Fatalf("snapshot after the panic: ok=%v %+v", ok, snap.Ledger.Task)
	}
}

func TestBudgetLateHookAfterStopTaskLeavesNoLedger(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	s := &Server{engine: e, m: e.m}
	e.budgetOnUsage(usageRow("1", 0, 10, 1))
	e.StopTask("1")
	// The archive path stops the task before the manager forgets it: a hook in between still sees
	// a live task and builds a ledger for it.
	e.budgetOnUsage(usageRow("1", 0, 10, 1))
	if !e.budgetHasLedger("1") {
		t.Fatal("the premise failed: the late hook should have built a ledger")
	}
	s.forgetArchivedTask("1", 1)
	if e.budgetHasLedger("1") {
		t.Fatal("the ledger of an archived task survived")
	}
	if _, ok := e.m.Task("1"); ok {
		t.Fatal("the task is still registered")
	}
	e.budgetOnUsage(usageRow("1", 0, 10, 1))
	if e.budgetHasLedger("1") {
		t.Fatal("a hook after the task is gone built a ledger")
	}
}

func TestBudgetEvictionOfARunningLedgerIsLoggedOnce(t *testing.T) {
	ids := make([]string, budgetMaxLedgers+3)
	for i := range ids {
		ids[i] = strconv.Itoa(i + 1)
	}
	tasks := runningTasks(ids...)
	tasks[0].Status = "done" // task 1 is the cheap victim
	e, _ := newBudgetUnitEngine(budgetEnv{}, tasks...)
	for i := 1; i <= budgetMaxLedgers; i++ {
		e.budgetOnUsage(usageRow(strconv.Itoa(i), 0, 10, 1))
	}
	readLog := captureBudgetLog(t)
	e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+1), 0, 10, 1)) // evicts terminal task 1: silent
	e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+2), 0, 10, 1)) // evicts a running one
	e.budgetOnUsage(usageRow(strconv.Itoa(budgetMaxLedgers+3), 0, 10, 1)) // evicts another: same window
	out := readLog()
	if n := countLines(out, "evicted the ledger"); n != 1 {
		t.Fatalf("eviction lines = %d, want 1:\n%s", n, out)
	}
	line := regexp.MustCompile(`\[budget\] ledger map full \(512\): evicted the ledger of task [0-9]+ while it was running; its totals are rebuilt from the recorded rows on its next call`)
	if !line.MatchString(out) {
		t.Fatalf("eviction line is not numbers and fixed words:\n%s", out)
	}
	if strings.Contains(out, "task 1 ") {
		t.Fatalf("the terminal task's eviction was logged:\n%s", out)
	}
}

func TestBudgetRejectedAndClampedRows(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	clock := time.Unix(1_700_000_000, 0)
	e.budget.limiter.now = func() time.Time { return clock }
	readLog := captureBudgetLog(t)
	neg := usageRow("1", 0, -1, 5)
	neg.CacheRead = -3
	e.budgetOnUsage(neg)
	e.budgetOnUsage(neg)
	clock = clock.Add(budgetLogWindow + time.Second)
	e.budgetOnUsage(neg)
	slow := usageRow("1", 0, 100, 10)
	slow.LatencyMs = -40 // a negative latency is clamped, the call is still counted
	e.budgetOnUsage(slow)
	snap, ok := e.BudgetSnapshot("1")
	out := readLog()
	if !ok || snap.Ledger.RowsRejected != 3 {
		t.Fatalf("rows rejected = %d (ok %v), want 3", snap.Ledger.RowsRejected, ok)
	}
	if snap.Ledger.Task.LLMCalls != 1 || snap.Ledger.Task.Tokens != 110 || snap.Ledger.Task.LLMTime != 0 {
		t.Fatalf("the clamped row must be counted with zero latency: %+v", snap.Ledger.Task)
	}
	if n := countLines(out, "usage row not counted: negative usage value"); n != 2 {
		t.Fatalf("rejected-row lines = %d, want 2 (one per window):\n%s", n, out)
	}
	if !strings.Contains(out, "(1 similar lines suppressed)") {
		t.Fatalf("the second line must say what was left out:\n%s", out)
	}
}

func TestBudgetFailureLogsOncePerWindowAndClass(t *testing.T) {
	boom := func(code string) func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
		return func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
			return db.BudgetSeed{}, fmt.Errorf("select: %w", &pgconn.PgError{Code: code, Message: "SECRET-QUERY-TEXT"})
		}
	}
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1", "2", "3", "4", "5", "6")...)
	clock := time.Unix(1_700_000_000, 0)
	e.budget.limiter.now = func() time.Time { return clock }
	readLog := captureBudgetLog(t)
	e.budget.loadSeed = boom("57014")
	for _, id := range []string{"1", "2", "3", "4"} {
		e.budgetOnUsage(usageRow(id, 0, 10, 1))
		e.budgetSettle()
	}
	e.budget.loadSeed = boom("08006") // another class: its own line
	e.budgetOnUsage(usageRow("5", 0, 10, 1))
	e.budgetSettle()
	clock = clock.Add(budgetLogWindow + time.Second)
	e.budget.loadSeed = boom("57014")
	e.budgetOnUsage(usageRow("6", 0, 10, 1))
	e.budgetSettle()
	out := readLog()
	if n := countLines(out, "rehydration failed: SQLSTATE 57014"); n != 2 {
		t.Fatalf("lines for one class = %d, want 2 (one per window):\n%s", n, out)
	}
	if n := countLines(out, "rehydration failed: SQLSTATE 08006"); n != 1 {
		t.Fatalf("lines for the other class = %d, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "(3 similar lines suppressed)") || strings.Contains(out, "SECRET") {
		t.Fatalf("want the suppressed count and no error text:\n%s", out)
	}
}

// ---- hooks never wait for the seed ----------------------------------------------------------

// blockingSeed returns a seed seam that blocks until release is closed, then returns seed. started
// is closed when the seed begins; hooked is what the seed was handed as its fence.
func blockingSeed(seed db.BudgetSeed) (load func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error), started, release chan struct{}) {
	started, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	load = func(ctx context.Context, _ string, hooked func() []db.UsageKey) (db.BudgetSeed, error) {
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
			return db.BudgetSeed{}, ctx.Err()
		}
		if hooked != nil {
			hooked()
		}
		return seed, nil
	}
	return load, started, release
}

func TestBudgetHookDoesNotWaitForTheSeed(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	seed := db.BudgetSeed{Rows: []budget.SeedRow{{IntentID: 0, Profile: "p", Calls: 4, Input: 400, Output: 40, FreshInput: 400}}}
	load, started, release := blockingSeed(seed)
	e.budget.loadSeed = load

	done := make(chan struct{})
	go func() {
		defer close(done)
		e.budgetOnUsage(usageRow("1", 5, 100, 10))                        // creates the ledger and starts the seed
		e.budgetOnUsage(usageRow("1", 5, 100, 10))                        // finds it being seeded
		e.budgetOnToolCall(agent.RunInfo{TaskID: 1, IntentID: 5}, "Bash") // so does a tool call
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("a hook call waited for the blocked seed")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the seed never started")
	}
	close(release)
	snap, ok := e.BudgetSnapshot("1")
	if !ok || snap.Source != budgetSourceRehydrated || snap.RehydrateError {
		t.Fatalf("snapshot: ok=%v source=%q rehydrate_error=%v", ok, snap.Source, snap.RehydrateError)
	}
	// 4 seeded calls plus the two hooked ones, each once; and the hooked tool call.
	if got := snap.Ledger.Task; got.LLMCalls != 6 || got.Tokens != 440+220 || got.ToolCalls != 1 {
		t.Fatalf("task spend %+v, want 6 calls, 660 tokens, 1 tool call", got)
	}
	// Later calls go straight to the ledger.
	e.budgetOnUsage(usageRow("1", 5, 100, 10))
	if snap, _ := e.BudgetSnapshot("1"); snap.Ledger.Task.LLMCalls != 7 {
		t.Fatalf("a call after the seed: %+v", snap.Ledger.Task)
	}
}

func TestBudgetSeedFenceCountsEachCallOnce(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	row := func(call string, attempt int) db.LLMUsage {
		u := usageRow("1", 0, 100, 10)
		u.CallID, u.Attempt = call, attempt
		return u
	}
	// The seed read the rows of c1 and c2 (hooked, then inserted before its snapshot). c3 was hooked but
	// its insert landed after the snapshot, c4 was hooked after the fence was asked for.
	e.budget.loadSeed = func(ctx context.Context, _ string, hooked func() []db.UsageKey) (db.BudgetSeed, error) {
		keys := hooked()
		slices.SortFunc(keys, func(a, b db.UsageKey) int {
			return strings.Compare(a.CallID+strconv.Itoa(a.Attempt), b.CallID+strconv.Itoa(b.Attempt))
		})
		if want := []db.UsageKey{{CallID: "c1"}, {CallID: "c2", Attempt: 1}, {CallID: "c3"}}; !slices.Equal(keys, want) {
			t.Errorf("fence keys %v, want %v", keys, want)
		}
		e.budgetOnUsage(row("c4", 0))
		return db.BudgetSeed{
			Rows:   []budget.SeedRow{{Profile: "p", Calls: 3, Input: 300, Output: 30, FreshInput: 300, Latency: 9 * time.Millisecond}}, // c0, c1, c2
			InSeed: map[db.UsageKey]struct{}{{CallID: "c1"}: {}, {CallID: "c2", Attempt: 1}: {}},
		}, nil
	}
	e.budget.loadPrices = func(context.Context) (map[string]budget.Prices, error) { return nil, nil }
	e.budgetOnUsage(row("c1", 0))
	e.budgetOnUsage(row("c2", 1))
	e.budgetOnUsage(row("c3", 0))
	e.budgetOnUsage(usageRow("1", 0, 100, 10)) // no call id: cannot be fenced, counted live
	snap, ok := e.BudgetSnapshot("1")
	if !ok || snap.RehydrateError {
		t.Fatalf("snapshot: ok=%v rehydrate_error=%v", ok, snap.RehydrateError)
	}
	// seed 3 (c0, c1, c2) + c3 + the call without an id + c4
	if got := snap.Ledger.Task; got.LLMCalls != 6 || got.Tokens != 330+3*110 {
		t.Fatalf("task spend %+v, want 6 calls and 660 tokens", got)
	}
}

func TestBudgetPendingBufferIsBounded(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	load, started, release := blockingSeed(db.BudgetSeed{})
	e.budget.loadSeed = load
	readLog := captureBudgetLog(t)
	for range budgetPendingMax + 5 {
		e.budgetOnUsage(usageRow("1", 0, 10, 1))
	}
	<-started
	close(release)
	snap, ok := e.BudgetSnapshot("1")
	out := readLog()
	if !ok || !snap.RehydrateError || !snap.ToolCallsPartial {
		t.Fatalf("a dropped call must flag the totals: ok=%v rehydrate_error=%v partial=%v", ok, snap.RehydrateError, snap.ToolCallsPartial)
	}
	if got := snap.Ledger.Task.LLMCalls; got != budgetPendingMax {
		t.Fatalf("counted %d calls, want the %d the buffer holds", got, budgetPendingMax)
	}
	if n := countLines(out, "5 call(s) not counted"); n != 1 {
		t.Fatalf("overflow lines = %d, want 1:\n%s", n, out)
	}
}

// ---- the API does not amplify its reads --------------------------------------------------------

func TestBudgetConcurrentSnapshotsShareOneSeed(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	var seeds atomic.Int32
	release := make(chan struct{})
	e.budget.loadSeed = func(ctx context.Context, _ string, _ func() []db.UsageKey) (db.BudgetSeed, error) {
		seeds.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
			return db.BudgetSeed{}, ctx.Err()
		}
		return db.BudgetSeed{Rows: []budget.SeedRow{{Profile: "p", Calls: 2, Input: 20, Output: 2, FreshInput: 20}}}, nil
	}
	const readers = 24
	type result struct {
		snap BudgetSnapshot
		ok   bool
		err  error
	}
	results := make(chan result, readers)
	for range readers {
		go func() {
			snap, ok, err := e.BudgetSnapshotContext(context.Background(), "1")
			results <- result{snap, ok, err}
		}()
	}
	time.Sleep(100 * time.Millisecond) // let the readers join the seed
	close(release)
	for range readers {
		r := <-results
		if r.err != nil || !r.ok || r.snap.Source != budgetSourceSnapshot || r.snap.Ledger.Task.LLMCalls != 2 {
			t.Fatalf("snapshot: err=%v ok=%v source=%q spend=%+v", r.err, r.ok, r.snap.Source, r.snap.Ledger.Task)
		}
	}
	if n := seeds.Load(); n != 1 {
		t.Fatalf("%d concurrent reads ran %d seeds, want 1", readers, n)
	}
	for range 10 { // within the cache window: still no new seed
		if _, ok := e.BudgetSnapshot("1"); !ok {
			t.Fatal("no snapshot")
		}
	}
	if n := seeds.Load(); n != 1 {
		t.Fatalf("reads within the cache window ran %d seeds, want 1", n)
	}
	if n := e.budgetLedgerCount(); n != 0 {
		t.Fatalf("one-shot reads stored %d ledgers", n)
	}
	old := budgetSnapshotTTL
	budgetSnapshotTTL = 0
	defer func() { budgetSnapshotTTL = old }()
	if _, ok := e.BudgetSnapshot("1"); !ok || seeds.Load() != 2 {
		t.Fatalf("an expired snapshot must be read again: seeds = %d", seeds.Load())
	}
}

func TestBudgetCancelledRequestCancelsTheSeed(t *testing.T) {
	// The seed timeout is 2 s: only the cancellation ends a seed with Canceled instead of a timeout.
	newEngine := func() (*Engine, chan struct{}, chan error, chan struct{}) {
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		started, seedEnded, release := make(chan struct{}), make(chan error, 1), make(chan struct{})
		var once sync.Once
		e.budget.loadSeed = func(ctx context.Context, _ string, _ func() []db.UsageKey) (db.BudgetSeed, error) {
			once.Do(func() { close(started) })
			select {
			case <-release:
				seedEnded <- nil
				return db.BudgetSeed{}, nil
			case <-ctx.Done():
				seedEnded <- ctx.Err()
				return db.BudgetSeed{}, ctx.Err()
			}
		}
		return e, started, seedEnded, release
	}

	t.Run("the only request goes away", func(t *testing.T) {
		e, started, seedEnded, _ := newEngine()
		readLog := captureBudgetLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		errc := make(chan error, 1)
		go func() {
			_, _, err := e.BudgetSnapshotContext(ctx, "1")
			errc <- err
		}()
		<-started
		cancel()
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		select {
		case err := <-seedEnded:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("the seed ended with %v, want it cancelled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the seed kept running after its only request went away")
		}
		if e.budget.snapshots.get("1") != nil {
			t.Fatal("a cancelled read was cached")
		}
		if out := readLog(); strings.Contains(out, "rehydration failed") {
			t.Fatalf("a cancelled read is not a database failure:\n%s", out)
		}
	})

	t.Run("one of two requests goes away", func(t *testing.T) {
		e, started, seedEnded, release := newEngine()
		ctxA, cancelA := context.WithCancel(context.Background())
		errA, errB := make(chan error, 1), make(chan error, 1)
		var snapB BudgetSnapshot
		go func() {
			_, _, err := e.BudgetSnapshotContext(ctxA, "1")
			errA <- err
		}()
		<-started
		go func() {
			var err error
			snapB, _, err = e.BudgetSnapshotContext(context.Background(), "1")
			errB <- err
		}()
		for { // both are waiting for the one seed
			e.budget.snapFlight.mu.Lock()
			c := e.budget.snapFlight.calls["1"]
			n := 0
			if c != nil {
				n = c.waiters
			}
			e.budget.snapFlight.mu.Unlock()
			if n == 2 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		cancelA()
		if err := <-errA; !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		select {
		case err := <-seedEnded:
			t.Fatalf("the seed ended (%v) while a request still waited for it", err)
		case <-time.After(50 * time.Millisecond):
		}
		close(release)
		if err := <-errB; err != nil || snapB.Source != budgetSourceSnapshot {
			t.Fatalf("the remaining request: err=%v source=%q", err, snapB.Source)
		}
	})
}

func TestBudgetPriceReadsAreThrottled(t *testing.T) {
	old := budgetPriceTTL
	defer func() { budgetPriceTTL = old }()
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1", "2")...)
	e.budget.loadSeed = func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
		return db.BudgetSeed{}, nil
	}
	var reads atomic.Int32
	var fail atomic.Bool
	e.budget.loadPrices = func(context.Context) (map[string]budget.Prices, error) {
		reads.Add(1)
		if fail.Load() {
			return nil, &pgconn.PgError{Code: "57014"}
		}
		return map[string]budget.Prices{"p": {Input: 2, Output: 4}}, nil
	}
	readLog := captureBudgetLog(t)
	e.budgetOnUsage(usageRow("1", 0, 1_000_000, 0))
	e.budgetOnUsage(usageRow("2", 0, 1_000_000, 0))
	e.budgetSettle()
	for range 50 {
		for _, id := range []string{"1", "2"} {
			if snap, ok := e.BudgetSnapshot(id); !ok || snap.Ledger.CostUnknown || snap.Ledger.CostEUR != 2 || snap.PricesStale {
				t.Fatalf("task %s: ok=%v cost=%v unknown=%v stale=%v", id, ok, snap.Ledger.CostEUR, snap.Ledger.CostUnknown, snap.PricesStale)
			}
		}
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("100 reads of two ledgers read the prices %d times, want 1", n)
	}

	budgetPriceTTL = 0 // every read goes to the database, and a failure keeps the last prices
	fail.Store(true)
	for range 5 {
		snap, ok := e.BudgetSnapshot("1")
		if !ok || !snap.PricesStale || snap.Ledger.CostUnknown || snap.Ledger.CostEUR != 2 {
			t.Fatalf("failed price read: ok=%v stale=%v cost=%v unknown=%v", ok, snap.PricesStale, snap.Ledger.CostEUR, snap.Ledger.CostUnknown)
		}
	}
	if n := countLines(readLog(), "profile prices unavailable: SQLSTATE 57014"); n != 1 {
		t.Fatalf("5 failed reads logged %d lines, want 1", n)
	}
	fail.Store(false)
	if snap, _ := e.BudgetSnapshot("1"); snap.PricesStale {
		t.Fatal("prices still flagged stale after a good read")
	}
}

func TestBudgetRepeatedSnapshotFailuresLogOnce(t *testing.T) {
	old := budgetSnapshotTTL
	budgetSnapshotTTL = 0 // no cache: every read runs the seed
	defer func() { budgetSnapshotTTL = old }()
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
	var seeds atomic.Int32
	e.budget.loadSeed = func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
		seeds.Add(1)
		return db.BudgetSeed{}, &pgconn.PgError{Code: "57014", Message: "SECRET-QUERY-TEXT"}
	}
	readLog := captureBudgetLog(t)
	for range 10 {
		snap, ok := e.BudgetSnapshot("1")
		if !ok || !snap.RehydrateError || snap.Source != budgetSourceSnapshot {
			t.Fatalf("snapshot: ok=%v rehydrate_error=%v source=%q", ok, snap.RehydrateError, snap.Source)
		}
	}
	out := readLog()
	if seeds.Load() != 10 || countLines(out, "rehydration failed: SQLSTATE 57014") != 1 || strings.Contains(out, "SECRET") {
		t.Fatalf("seeds = %d, want 10 and one log line without the error text:\n%s", seeds.Load(), out)
	}
}

// ---- AC8: a failed seed ----------------------------------------------------------------------

func TestBudgetSeedFailureIsLiveOnly(t *testing.T) {
	boom := func(e *Engine) {
		e.budget.loadSeed = func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
			return db.BudgetSeed{}, fmt.Errorf("select: %w", &pgconn.PgError{Code: "57014", Message: "canceling statement SECRET-QUERY-TEXT"})
		}
	}
	check := func(t *testing.T, e *Engine, readLog func() string, wantClass string) {
		t.Helper()
		e.budgetOnUsage(usageRow("1", 0, 100, 10)) // returns normally
		e.budgetOnUsage(usageRow("1", 0, 100, 10))
		snap, ok := e.BudgetSnapshot("1")
		out := readLog()
		if !ok || snap.Source != budgetSourceLiveOnly || !snap.RehydrateError || !snap.ToolCallsPartial {
			t.Fatalf("snapshot: ok=%v source=%q rehydrate_error=%v partial=%v", ok, snap.Source, snap.RehydrateError, snap.ToolCallsPartial)
		}
		if snap.Ledger.Task.LLMCalls != 2 || snap.Ledger.Task.Tokens != 220 {
			t.Fatalf("the live calls must still be counted: %+v", snap.Ledger.Task)
		}
		want := "[budget] task 1 rehydration failed: " + wantClass
		if n := countLines(out, "rehydration failed"); n != 1 || !strings.Contains(out, want) {
			t.Fatalf("want exactly one line %q, log:\n%s", want, out)
		}
		if strings.Contains(out, "SECRET") {
			t.Fatalf("the error text must not be logged:\n%s", out)
		}
	}

	t.Run("database error: the SQLSTATE only", func(t *testing.T) {
		readLog := captureBudgetLog(t)
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		boom(e)
		check(t, e, readLog, "SQLSTATE 57014")
	})

	t.Run("timeout", func(t *testing.T) {
		old := budgetSeedTimeout
		budgetSeedTimeout = 40 * time.Millisecond
		defer func() { budgetSeedTimeout = old }()
		readLog := captureBudgetLog(t)
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		e.budget.loadSeed = func(ctx context.Context, _ string, _ func() []db.UsageKey) (db.BudgetSeed, error) {
			<-ctx.Done()
			return db.BudgetSeed{}, ctx.Err()
		}
		start := time.Now()
		check(t, e, readLog, "timeout")
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("the seed was not bounded: %v", d)
		}
	})

	t.Run("closed pool", func(t *testing.T) {
		readLog := captureBudgetLog(t)
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		e.m.pg = closedPool(t)
		check(t, e, readLog, "SQLSTATE unknown")
	})

	t.Run("a panic in the seed", func(t *testing.T) {
		readLog := captureBudgetLog(t)
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		e.budget.loadSeed = func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) { panic("SECRET-PANIC") }
		check(t, e, readLog, "panic")
	})

	t.Run("no database is live only without an error", func(t *testing.T) {
		readLog := captureBudgetLog(t)
		e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("1")...)
		e.budgetOnUsage(usageRow("1", 0, 100, 10))
		snap, ok := e.BudgetSnapshot("1")
		out := readLog()
		if !ok || snap.Source != budgetSourceLiveOnly || snap.RehydrateError || snap.ToolCallsPartial {
			t.Fatalf("snapshot: ok=%v source=%q rehydrate_error=%v partial=%v", ok, snap.Source, snap.RehydrateError, snap.ToolCallsPartial)
		}
		if strings.Contains(out, "[budget]") {
			t.Fatalf("nothing to report without a database:\n%s", out)
		}
	})
}

// closedPool returns a database handle whose pool is closed: every query fails at once.
func closedPool(t *testing.T) *db.DB {
	t.Helper()
	pool, err := sql.Open("pgx", "postgres://nobody@127.0.0.1:1/none?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	return &db.DB{DB: pool}
}

// ---- hooks: what is counted, what is logged ---------------------------------------------------

func TestBudgetWouldStopLoggedOncePerCrossing(t *testing.T) {
	env := budgetEnv{"ARTEX_TASK_BUDGET_TOKENS": "100000", "ARTEX_INTENT_BUDGET_TURNS": "2"}
	e, _ := newBudgetUnitEngine(env, runningTasks("7")...)
	readLog := captureBudgetLog(t)
	for i := 0; i < 12; i++ {
		e.budgetOnUsage(usageRow("7", 3, 9_000, 100))
	}
	out := readLog()
	taskStop := regexp.MustCompile(`\[budget\] task 7 would stop: tokens 100\d{3}/100000 \(observe\)`)
	taskWrap := regexp.MustCompile(`\[budget\] task 7 would wrap up: tokens 8\d{4}/80000 \(observe\)`)
	if n := len(taskStop.FindAllString(out, -1)); n != 1 {
		t.Fatalf("task would-stop lines = %d, want 1:\n%s", n, out)
	}
	if n := len(taskWrap.FindAllString(out, -1)); n != 1 {
		t.Fatalf("task reserve lines = %d, want 1:\n%s", n, out)
	}
	if n := countLines(out, "task 7 intent 3 would stop: llm_calls 2/2 (observe)"); n != 1 {
		t.Fatalf("intent would-stop lines = %d, want 1:\n%s", n, out)
	}
	// numbers, ids and fixed words only
	line := regexp.MustCompile(`^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?\[budget\] task 7( intent 3)? would (stop|wrap up): [a-z_]+ [0-9.]+/[0-9.]+ \(observe\)$`)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(l, "[budget]") {
			continue
		}
		if !line.MatchString(l) {
			t.Fatalf("a budget log line holds more than numbers and ids: %q", l)
		}
	}
}

func TestBudgetCountsToolCallsAndRoundsAndNamesExclusions(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{}, runningTasks("7")...)
	e.plannerRound.Store("7", 3)
	planner := usageRow("7", 0, 100, 10)
	planner.Worker = "planner"
	e.budgetOnUsage(planner)
	e.budgetOnUsage(usageRow("7", 5, 50, 5)) // a worker call is not attributed to a planner round
	e.budgetOnToolCall(agent.RunInfo{TaskID: 7, IntentID: 5}, "Bash")
	e.budgetOnToolCall(agent.RunInfo{TaskID: 7, IntentID: 5}, "WebFetch")
	snap, ok := e.BudgetSnapshot("7")
	if !ok {
		t.Fatal("no snapshot")
	}
	if snap.Ledger.Task.ToolCalls != 2 || snap.Ledger.Task.LLMCalls != 2 {
		t.Fatalf("task spend %+v", snap.Ledger.Task)
	}
	rounds := map[int]int64{}
	for _, r := range snap.Ledger.Rounds {
		rounds[r.Round] = r.Spend.Tokens
	}
	if rounds[3] != 110 || rounds[0] != 55 || snap.PlannerRound != 3 {
		t.Fatalf("rounds %v, planner round %d", rounds, snap.PlannerRound)
	}
	found := false
	for _, n := range snap.ToolCallsExcluded {
		found = found || n == "web_search"
	}
	if !found {
		t.Fatalf("tool_calls_excluded = %v, want web_search named", snap.ToolCallsExcluded)
	}
}

func TestBudgetOffMode(t *testing.T) {
	e, _ := newBudgetUnitEngine(budgetEnv{"ARTEX_BUDGET": "off"}, runningTasks("1")...)
	t.Cleanup(func() { llmrec.SetUsageHook(nil); agent.SetToolCallHook(nil) })
	wireBudget(e)
	e.budgetOnUsage(usageRow("1", 0, 10, 1))
	e.budgetOnToolCall(agent.RunInfo{TaskID: 1}, "Bash")
	e.budgetRunStarted("1")
	if n := e.budgetLedgerCount(); n != 0 {
		t.Fatalf("mode off made %d ledgers", n)
	}
	snap, ok := e.BudgetSnapshot("1")
	if !ok || snap.Mode != budgetModeOff || snap.Source != "" || snap.Ledger.Task.LLMCalls != 0 {
		t.Fatalf("mode off snapshot: ok=%v %+v", ok, snap)
	}
	if _, ok := e.BudgetSnapshot("nope"); ok {
		t.Fatal("an unknown task must be unknown in mode off too")
	}
}

// ---- integration: PostgreSQL ---------------------------------------------------------------------

// budgetFixtureProvider returns a fixed usage (or an error) for every call.
type budgetFixtureProvider struct {
	usage llm.Usage
	err   error
}

func (p *budgetFixtureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("stream is not used"))
	}
}

func (p *budgetFixtureProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.err != nil {
		return llm.Message{}, "", p.usage, p.err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", p.usage, nil
}

type budgetPGFixture struct {
	t *testing.T
	m *Manager
}

func newBudgetPGFixture(t *testing.T) *budgetPGFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "", testDSN())
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() {
		llmrec.SetUsageHook(nil)
		agent.SetToolCallHook(nil)
		_ = m.Close()
	})
	return &budgetPGFixture{t: t, m: m}
}

func (f *budgetPGFixture) engine(env budgetEnv) *Engine {
	e := NewEngine(f.m)
	e.budget.getenv = env.get
	e.budget.warner = (&budgetWarnings{}).warner()
	return e
}

// wire installs the process-wide hooks for e, the way the server constructor does.
func (f *budgetPGFixture) wire(e *Engine) { wireBudget(e) }

func (f *budgetPGFixture) newTask() *Task {
	f.t.Helper()
	task, err := f.m.CreateTaskWithOptions("budget fixture", "budget goal", db.TaskCreateOptions{})
	if err != nil {
		f.t.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	f.t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID)
		_, _ = f.m.pg.Exec(`DELETE FROM tool_usage WHERE task_id=$1`, id)
		_ = f.m.pg.DeleteTask(id)
	})
	return task
}

// profile saves a priced profile (EUR per 1M tokens) and removes it at the end.
func (f *budgetPGFixture) profile(tag string, p db.LLMProfile) string {
	f.t.Helper()
	p.Name = fmt.Sprintf("budget-%s-%d", tag, time.Now().UnixNano())
	p.Format, p.Model = "anthropic", "fixture"
	id, err := f.m.pg.SaveProfile(&p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	return p.Name
}

// call records one LLM call of the task through a recorder, as a real run does: the usage hook
// runs before the insert. intent 0 is a planner call.
func (f *budgetPGFixture) call(task *Task, pg *db.DB, profile string, intent int64, usage llm.Usage, callErr error) {
	f.t.Helper()
	rec := llmrec.Wrap(&budgetFixtureProvider{usage: usage, err: callErr}, pg, "fixture-model", profile, "", "", func() bool { return false })
	session := fmt.Sprintf("exp%d-planner", task.ExpID)
	if intent > 0 {
		session = fmt.Sprintf("exp%d-worker-i%d", task.ExpID, intent)
	}
	ctx := transcript.WithSessionID(llmrec.WithTaskID(context.Background(), task.ID), session)
	_, _, _, err := rec.Complete(ctx, llm.CompletionRequest{})
	if !errors.Is(err, callErr) {
		f.t.Errorf("call: err = %v, want %v", err, callErr) // Errorf: also called from goroutines
	}
}

type budgetFixtureCall struct {
	intent  int64
	profile string
	usage   llm.Usage
	fail    bool
}

// fixtureCalls: cache buckets inside input, one call with the buckets reported separately
// (input < cache_read + cache_write), a zero-usage error call, two profiles, two intents, a planner call.
func fixtureCalls(a, b string) []budgetFixtureCall {
	return []budgetFixtureCall{
		{0, a, llm.Usage{InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 300, CacheWriteTokens: 100}, false},
		{5, a, llm.Usage{InputTokens: 50, OutputTokens: 5}, false},
		{5, a, llm.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 300, CacheWriteTokens: 50}, false},
		{5, a, llm.Usage{}, true},
		{6, b, llm.Usage{InputTokens: 400, OutputTokens: 80}, false},
	}
}

func (f *budgetPGFixture) runCalls(task *Task, calls []budgetFixtureCall) {
	f.t.Helper()
	for _, c := range calls {
		var err error
		if c.fail {
			err = errors.New("provider failed")
		}
		f.call(task, f.m.pg, c.profile, c.intent, c.usage, err)
	}
}

type usageSums struct{ calls, in, out, cacheRead, cacheWrite, fresh, latencyMs int64 }

func (f *budgetPGFixture) sums(taskID string) usageSums {
	f.t.Helper()
	var s usageSums
	err := f.m.pg.QueryRow(`SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0),
 COALESCE(SUM(GREATEST(0,input_tokens-cache_read-cache_write)),0), COALESCE(SUM(latency_ms),0) FROM llm_usage WHERE task_id=$1`, taskID).
		Scan(&s.calls, &s.in, &s.out, &s.cacheRead, &s.cacheWrite, &s.fresh, &s.latencyMs)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func requireSpendEquals(t *testing.T, got budget.Spend, want usageSums, what string) {
	t.Helper()
	w := budget.Spend{Tokens: want.in + want.out, Input: want.in, FreshInput: want.fresh, Output: want.out, CacheRead: want.cacheRead,
		CacheWrite: want.cacheWrite, LLMCalls: want.calls, LLMTime: time.Duration(want.latencyMs) * time.Millisecond, ToolCalls: got.ToolCalls}
	if got != w {
		t.Fatalf("%s differs from SUM(llm_usage):\n got %+v\nwant %+v", what, got, w)
	}
}

func (f *budgetPGFixture) snapshot(e *Engine, taskID string) BudgetSnapshot {
	f.t.Helper()
	snap, ok := e.BudgetSnapshot(taskID)
	if !ok {
		f.t.Fatalf("task %s is unknown to the engine", taskID)
	}
	return snap
}

// ---- AC6: restart ----------------------------------------------------------------------------------

func TestBudgetRehydratesAfterRestart(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	a := f.profile("restart-a", db.LLMProfile{PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 2.5})
	b := f.profile("restart-b", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	env := budgetEnv{"ARTEX_TASK_BUDGET_TURNS": "5"} // five calls in the fixture: reserve line at 3, limit at 5

	// Before the restart: calls through a recorder with the hooks installed, and tool calls.
	e1 := f.engine(env)
	f.wire(e1)
	readLog := captureBudgetLog(t)
	f.runCalls(task, fixtureCalls(a, b))
	for _, intent := range []int64{5, 5, 6} {
		agentCall := agent.RunInfo{TaskID: taskNum, IntentID: intent}
		e1.budgetOnToolCall(agentCall, "Bash") // what the guarded tool reports
	}
	// Two of them are catalog tools, which the metering wrapper also writes to tool_usage.
	for range 2 {
		if err := f.m.pg.InsertToolUsage(&db.ToolUsage{ToolKey: "zz_budget_tool", TaskID: taskNum, IntentID: 5}); err != nil {
			t.Fatal(err)
		}
	}
	s1 := f.snapshot(e1, task.ID)
	firstRun := readLog()
	if s1.Ledger.Task.ToolCalls != 3 {
		t.Fatalf("live tool calls = %d, want 3", s1.Ledger.Task.ToolCalls)
	}
	requireSpendEquals(t, s1.Ledger.Task, f.sums(task.ID), "live ledger")
	if n := countLines(firstRun, "task "+task.ID+" would stop: llm_calls"); n != 1 {
		t.Fatalf("live would-stop lines = %d, want 1:\n%s", n, firstRun)
	}

	// The restart: a new engine and ledger on the same database.
	secondLog := captureBudgetLog(t)
	e2 := f.engine(env)
	e2.budgetRunStarted(task.ID) // what Run does for a restored task
	s2 := f.snapshot(e2, task.ID)
	out := secondLog()
	if s2.Source != budgetSourceRehydrated || s2.RehydrateError {
		t.Fatalf("source = %q, rehydrate_error = %v", s2.Source, s2.RehydrateError)
	}
	requireSpendEquals(t, s2.Ledger.Task, f.sums(task.ID), "rehydrated ledger")
	zeroTools := func(s budget.Spend) budget.Spend { s.ToolCalls = 0; return s }
	if zeroTools(s1.Ledger.Task) != zeroTools(s2.Ledger.Task) {
		t.Fatalf("task spend changed over the restart:\n S1 %+v\n S2 %+v", s1.Ledger.Task, s2.Ledger.Task)
	}
	if len(s1.Ledger.Intents) != len(s2.Ledger.Intents) {
		t.Fatalf("intents: S1 %+v, S2 %+v", s1.Ledger.Intents, s2.Ledger.Intents)
	}
	for i := range s1.Ledger.Intents {
		g, w := s2.Ledger.Intents[i], s1.Ledger.Intents[i]
		if g.ID != w.ID || zeroTools(g.Spend) != zeroTools(w.Spend) {
			t.Fatalf("intent %d changed over the restart:\n S1 %+v\n S2 %+v", w.ID, w, g)
		}
	}
	if !s2.ToolCallsPartial || s2.Ledger.Task.ToolCalls != 2 {
		t.Fatalf("tool calls after the restart: partial=%v calls=%d, want a lower bound of 2 (tool_usage rows)", s2.ToolCallsPartial, s2.Ledger.Task.ToolCalls)
	}
	if len(s2.Ledger.Rounds) != 0 {
		t.Fatalf("rounds are reset by a restart: %+v", s2.Ledger.Rounds)
	}
	// Task-level crossings: the intent lines follow the parent's remaining budget, which a seed
	// sees only at its end state, so their lines can differ between a live and a rebuilt ledger.
	taskKeys := func(cs []budget.Crossing, zeroTime bool) map[string]bool {
		keys := map[string]bool{}
		for _, c := range cs {
			if c.Level != "task" {
				continue
			}
			if c.At.IsZero() != zeroTime {
				t.Fatalf("crossing %+v: zero time = %v, want %v", c, c.At.IsZero(), zeroTime)
			}
			keys[fmt.Sprintf("%s/%v/%v", c.Dimension, c.Line, c.Reserve)] = true
		}
		return keys
	}
	live, rebuilt := taskKeys(s1.Ledger.Crossings, false), taskKeys(s2.Ledger.Crossings, true)
	if len(live) != 2 || fmt.Sprint(live) != fmt.Sprint(rebuilt) {
		t.Fatalf("task crossings: live %v, rebuilt %v (S1 %+v)", live, rebuilt, s1.Ledger.Crossings)
	}
	if strings.Contains(out, "would stop") || strings.Contains(out, "would wrap up") {
		t.Fatalf("a would-stop line was logged again after the restart:\n%s", out)
	}
	if n := countLines(out, "rehydrated with "); n != 1 {
		t.Fatalf("summary lines = %d, want 1:\n%s", n, out)
	}

	// A task that never ran in this process, read before any ledger exists: a one-shot snapshot
	// with the same numbers, stored nowhere.
	e3 := f.engine(env)
	s3 := f.snapshot(e3, task.ID)
	if s3.Source != budgetSourceSnapshot || e3.budgetLedgerCount() != 0 {
		t.Fatalf("one-shot: source=%q ledgers=%d", s3.Source, e3.budgetLedgerCount())
	}
	requireSpendEquals(t, s3.Ledger.Task, f.sums(task.ID), "one-shot snapshot")
}

// ---- AC5 (rehydrated half): cost agrees with the dashboard -------------------------------------

func TestBudgetCostMatchesUsageByProfile(t *testing.T) {
	f := newBudgetPGFixture(t)
	priced := f.profile("cost-priced", db.LLMProfile{PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 2.5})
	noCacheRead := f.profile("cost-nocr", db.LLMProfile{PriceInputPerM: 2, PriceOutputPerM: 4})
	byProfile := func(name string) db.ProfileUsage {
		t.Helper()
		all, err := f.m.pg.UsageByProfile()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range all {
			if p.ProfileName == name {
				return p
			}
		}
		t.Fatalf("profile %s not in UsageByProfile", name)
		return db.ProfileUsage{}
	}
	e1 := f.engine(budgetEnv{})
	f.wire(e1)

	t.Run("priced profile, the separate-bucket row included", func(t *testing.T) {
		task := f.newTask()
		f.runCalls(task, []budgetFixtureCall{
			{0, priced, llm.Usage{InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 300, CacheWriteTokens: 100}, false},
			{5, priced, llm.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 300, CacheWriteTokens: 50}, false}, // input < read + write
			{5, priced, llm.Usage{}, true},
		})
		want := byProfile(priced)
		if want.CostEur == nil || want.CostUnknown {
			t.Fatalf("dashboard: %+v", want)
		}
		live := f.snapshot(e1, task.ID).Ledger
		e2 := f.engine(budgetEnv{})
		e2.budgetRunStarted(task.ID)
		rehydrated := f.snapshot(e2, task.ID)
		if rehydrated.Source != budgetSourceRehydrated {
			t.Fatalf("source = %q", rehydrated.Source)
		}
		for name, snap := range map[string]budget.Snapshot{"live": live, "rehydrated": rehydrated.Ledger} {
			if snap.CostUnknown || math.Abs(snap.CostEUR-*want.CostEur) > 1e-9 {
				t.Fatalf("%s cost = %v (unknown %v), UsageByProfile says %v", name, snap.CostEUR, snap.CostUnknown, *want.CostEur)
			}
		}
	})

	t.Run("a used cache bucket without a price is unknown, never zero", func(t *testing.T) {
		task := f.newTask()
		f.runCalls(task, []budgetFixtureCall{{5, noCacheRead, llm.Usage{InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 10}, false}})
		if want := byProfile(noCacheRead); !want.CostUnknown {
			t.Fatalf("dashboard: %+v", want)
		}
		if live := f.snapshot(e1, task.ID).Ledger; !live.CostUnknown {
			t.Fatalf("live cost = %v, want unknown", live.CostEUR)
		}
		e2 := f.engine(budgetEnv{})
		e2.budgetRunStarted(task.ID)
		if r := f.snapshot(e2, task.ID).Ledger; !r.CostUnknown {
			t.Fatalf("rehydrated cost = %v, want unknown", r.CostEUR)
		}
	})
}

// ---- AC6b: what a restart does not restore, revive, price change -----------------------------------

func TestBudgetFailedInsertMissingAfterRestart(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	prof := f.profile("failed-insert", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	e1 := f.engine(budgetEnv{})
	f.wire(e1)
	readLog := captureBudgetLog(t)
	f.call(task, f.m.pg, prof, 5, llm.Usage{InputTokens: 100, OutputTokens: 10}, nil)
	f.call(task, f.m.pg, prof, 5, llm.Usage{InputTokens: 200, OutputTokens: 20}, nil)
	f.call(task, closedPool(t), prof, 5, llm.Usage{InputTokens: 500, OutputTokens: 50}, nil) // the insert fails
	f.call(task, f.m.pg, prof, 6, llm.Usage{InputTokens: 300, OutputTokens: 30}, nil)
	s1 := f.snapshot(e1, task.ID)
	out := readLog()
	if !strings.Contains(out, "[llmusage] insert") {
		t.Fatalf("the failed insert leaves no trace:\n%s", out)
	}
	if s1.Ledger.Task.LLMCalls != 4 || s1.Ledger.Task.Tokens != 110+220+550+330 {
		t.Fatalf("before the restart the ledger includes the failed call: %+v", s1.Ledger.Task)
	}

	e2 := f.engine(budgetEnv{})
	e2.budgetRunStarted(task.ID)
	s2 := f.snapshot(e2, task.ID)
	if s2.Ledger.Task.LLMCalls != 3 || s2.Ledger.Task.Tokens != s1.Ledger.Task.Tokens-550 {
		t.Fatalf("after the restart the total is lower by exactly the failed call: %+v (before %+v)", s2.Ledger.Task, s1.Ledger.Task)
	}
	requireSpendEquals(t, s2.Ledger.Task, f.sums(task.ID), "rebuilt ledger")
}

func TestBudgetReviveKeepsLedger(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	prof := f.profile("revive", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	e := f.engine(budgetEnv{})
	f.wire(e)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); e.StopTask(task.ID) })

	f.call(task, f.m.pg, prof, 5, llm.Usage{InputTokens: 100, OutputTokens: 10}, nil)
	e.budget.mu.Lock()
	before := e.budget.ledgers[task.ID]
	e.budget.mu.Unlock()

	task.updateLifecycle(func(s *taskLifecycleState) { s.Status = "done" }) // settled
	if got := f.snapshot(e, task.ID).Ledger.Task; got.Tokens != 110 {
		t.Fatalf("a terminal task keeps its ledger: %+v", got)
	}
	task.updateLifecycle(func(s *taskLifecycleState) { s.Status = "running" }) // revived
	e.Run(ctx, task)
	f.call(task, f.m.pg, prof, 5, llm.Usage{InputTokens: 200, OutputTokens: 20}, nil)

	e.budget.mu.Lock()
	after := e.budget.ledgers[task.ID]
	e.budget.mu.Unlock()
	if after != before {
		t.Fatal("revive replaced the ledger")
	}
	if got := f.snapshot(e, task.ID).Ledger.Task; got.Tokens != 330 || got.LLMCalls != 2 {
		t.Fatalf("revive reset the ledger: %+v", got)
	}
	requireSpendEquals(t, f.snapshot(e, task.ID).Ledger.Task, f.sums(task.ID), "revived ledger")
}

func TestBudgetCostFollowsPriceChange(t *testing.T) {
	old := budgetPriceTTL
	budgetPriceTTL = 0 // the prices are read on every snapshot; throttling is tested on its own
	defer func() { budgetPriceTTL = old }()
	f := newBudgetPGFixture(t)
	task := f.newTask()
	prof := f.profile("price-change", db.LLMProfile{PriceInputPerM: 2, PriceOutputPerM: 4, PriceCacheReadPerM: 0.2, PriceCacheWritePerM: 2.5})
	e1 := f.engine(budgetEnv{})
	f.wire(e1)
	f.runCalls(task, []budgetFixtureCall{
		{0, prof, llm.Usage{InputTokens: 1000000, OutputTokens: 100000, CacheReadTokens: 300000, CacheWriteTokens: 100000}, false},
		{5, prof, llm.Usage{InputTokens: 500000, OutputTokens: 50000}, false},
	})
	// fresh = 600000 + 500000, output = 150000, read = 300000, write = 100000
	wantCost := func(in, out, cr, cw float64) float64 { return 1.1*in + 0.15*out + 0.3*cr + 0.1*cw }
	e2 := f.engine(budgetEnv{})
	e2.budgetRunStarted(task.ID)

	check := func(label string, in, out, cr, cw float64) {
		t.Helper()
		want := wantCost(in, out, cr, cw)
		for name, e := range map[string]*Engine{"live": e1, "rehydrated": e2} {
			snap := f.snapshot(e, task.ID)
			if snap.Ledger.CostUnknown || math.Abs(snap.Ledger.CostEUR-want) > 1e-9 {
				t.Fatalf("%s, %s: cost = %v (unknown %v), want %v", label, name, snap.Ledger.CostEUR, snap.Ledger.CostUnknown, want)
			}
			if snap.Ledger.Task.Tokens != 1650000 {
				t.Fatalf("%s, %s: tokens moved: %d", label, name, snap.Ledger.Task.Tokens)
			}
		}
	}
	check("before", 2, 4, 0.2, 2.5)
	if _, err := f.m.pg.Exec(`UPDATE llm_profiles SET price_input_per_m=3, price_output_per_m=6 WHERE name=$1`, prof); err != nil {
		t.Fatal(err)
	}
	check("after", 3, 6, 0.2, 2.5)
}

// ---- AC6c: wiring order ---------------------------------------------------------------------------------

func TestBudgetHooksWiredBeforeRestore(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	prof := f.profile("wired", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	if st := task.lifecycleSnapshot(); isTerminalStatus(st.Status) || st.Queued {
		t.Fatalf("the fixture task must be restored as a running task: %+v", st)
	}
	// An already cancelled context: the restored runtimes start and stop at once, as in the other
	// constructor tests, but Run still builds the ledger of the restored task.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, f.m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		for _, tk := range f.m.List() {
			s.engine.StopTask(tk.ID)
		}
	})
	if !s.engine.budget.wired.Load() {
		t.Fatal("the server constructor did not install the budget hooks")
	}
	if n := s.engine.budget.runBeforeWire.Load(); n != 0 {
		t.Fatalf("%d run(s) were started by restoreTaskRuntimes before the hooks were installed", n)
	}
	// A call of a runtime restored at start is in the ledger: the ledger exists since Run, and the hook feeds it.
	if !s.engine.budgetHasLedger(task.ID) {
		t.Fatal("the restored task has no ledger")
	}
	f.call(task, f.m.pg, prof, 5, llm.Usage{InputTokens: 100, OutputTokens: 10}, nil)
	snap := f.snapshot(s.engine, task.ID)
	if snap.Source != budgetSourceRehydrated || snap.Ledger.Task.LLMCalls != 1 || snap.Ledger.Task.Tokens != 110 {
		t.Fatalf("snapshot after a recorded call: source=%q spend=%+v", snap.Source, snap.Ledger.Task)
	}
}

// ---- AC7: a live call racing the seed is counted exactly once ---------------------------------------------

func TestBudgetConcurrentSeedExact(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	prof := f.profile("concurrent", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	e := f.engine(budgetEnv{})
	// A slow seed holds the calls of the other goroutines in the buffer while their rows are inserted
	// before the seed query runs: the fence must keep those rows from being counted twice.
	e.budget.loadSeed = func(ctx context.Context, id string, hooked func() []db.UsageKey) (db.BudgetSeed, error) {
		time.Sleep(60 * time.Millisecond)
		return f.m.pg.TaskBudgetSeedFenced(ctx, id, hooked)
	}
	f.wire(e)

	usage := llm.Usage{InputTokens: 1000, OutputTokens: 100, CacheReadTokens: 200}
	const before, goroutines, perGoroutine = 7, 32, 4
	for range before { // rows that exist before any ledger does: only the seed can know them
		if err := f.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: task.ID, ProfileName: prof, InputTokens: 1000, OutputTokens: 100, CacheRead: 200, Status: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range perGoroutine {
				f.call(task, f.m.pg, prof, int64(g%3), usage, nil)
			}
		}()
	}
	close(start)
	wg.Wait()

	snap := f.snapshot(e, task.ID)
	if snap.Source != budgetSourceRehydrated || snap.RehydrateError {
		t.Fatalf("source = %q, rehydrate_error = %v", snap.Source, snap.RehydrateError)
	}
	total := int64(before + goroutines*perGoroutine)
	if snap.Ledger.Task.LLMCalls != total || snap.Ledger.Task.Tokens != total*1100 || snap.Ledger.Task.CacheRead != total*200 {
		t.Fatalf("task spend %+v, want %d calls of 1100 tokens", snap.Ledger.Task, total)
	}
	requireSpendEquals(t, snap.Ledger.Task, f.sums(task.ID), "ledger after the race")
}

// ---- AC9/AC10: observing changes no outcome --------------------------------------------------------------

// There is no server fixture that runs a planner and a worker against a scripted model, so this
// drives the metered paths of one task (recorded LLM calls and tool call reports, planner and
// intent lanes) in three modes and compares everything a run can see: what each call returns,
// the persisted rows, the task's status and flags, and whether work remains. The prompt-byte
// half is proven by the diff: no file that builds a prompt or a tool list is touched.
func TestBudgetObserveChangesNoOutcome(t *testing.T) {
	f := newBudgetPGFixture(t)
	prof := f.profile("outcome", db.LLMProfile{PriceInputPerM: 1, PriceOutputPerM: 1})
	allOne := budgetEnv{"ARTEX_TASK_BUDGET_TOKENS": "1", "ARTEX_TASK_BUDGET_TURNS": "1", "ARTEX_TASK_BUDGET_TOOL_CALLS": "1", "ARTEX_TASK_BUDGET_COST_EUR": "0.000001",
		"ARTEX_INTENT_BUDGET_TOKENS": "1", "ARTEX_INTENT_BUDGET_TURNS": "1", "ARTEX_INTENT_BUDGET_TOOL_CALLS": "1"}
	type outcome struct {
		results     []string
		rows        usageSums
		status      string
		paused      bool
		queued      bool
		activeWork  bool
		engPaused   bool
		engSettling bool
	}
	run := func(t *testing.T, env budgetEnv) (outcome, *Engine, string) {
		task := f.newTask()
		e := f.engine(env)
		f.wire(e)
		// The crossing lines go to a per-engine sink, not the process-wide logger: the seed runs on
		// its own goroutine and logs when it is done, and other tests swap the global logger.
		warns := &budgetWarnings{}
		e.budget.logf = warns.warner().logf
		if _, err := task.Store.AddIntent(map[string]any{"summary": "fixture intent"}, 0, nil, "seed"); err != nil {
			t.Fatal(err)
		}
		var o outcome
		taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
		for i, c := range fixtureCalls(prof, prof) {
			rec := llmrec.Wrap(&budgetFixtureProvider{usage: c.usage}, f.m.pg, "fixture-model", prof, "", "", func() bool { return false })
			session := fmt.Sprintf("exp%d-planner", task.ExpID)
			if c.intent > 0 {
				session = fmt.Sprintf("exp%d-worker-i%d", task.ExpID, c.intent)
			}
			ctx := transcript.WithSessionID(llmrec.WithTaskID(context.Background(), task.ID), session)
			msg, stop, usage, err := rec.Complete(ctx, llm.CompletionRequest{})
			o.results = append(o.results, fmt.Sprintf("%d|%s|%s|%+v|%v", i, msg.Text(), stop, usage, err))
			e.budgetOnToolCall(agent.RunInfo{TaskID: taskNum, IntentID: c.intent}, "Bash")
		}
		o.rows = f.sums(task.ID)
		o.rows.latencyMs = 0 // wall-clock, differs between runs
		st := task.lifecycleSnapshot()
		o.status, o.paused, o.queued = st.Status, st.Paused, st.Queued
		o.activeWork, _ = task.Store.HasActiveIntent()
		o.engPaused, o.engSettling = e.IsPaused(task.ID), e.isSettling(task.ID)
		e.budgetSettle() // the seed goroutine logs the crossings when it finishes
		llmrec.SetUsageHook(nil)
		agent.SetToolCallHook(nil)
		return o, e, strings.Join(warns.all(), "\n")
	}

	free, eFree, freeLog := run(t, budgetEnv{})
	limited, eLimited, limitedLog := run(t, allOne)
	off, eOff, offLog := run(t, budgetEnv{"ARTEX_BUDGET": "off"})
	if fmt.Sprintf("%+v", free) != fmt.Sprintf("%+v", limited) || fmt.Sprintf("%+v", free) != fmt.Sprintf("%+v", off) {
		t.Fatalf("outcomes differ:\n unlimited %+v\n limits=1  %+v\n off       %+v", free, limited, off)
	}
	if isTerminalStatus(free.status) || !free.activeWork {
		t.Fatalf("the fixture task should not be settled and should still have work: %+v", free)
	}
	// The limits really applied: they were crossed and observed, and nothing else happened.
	if n := countLines(limitedLog, "would stop"); n < 3 {
		t.Fatalf("with every limit at 1 the log holds %d would-stop lines, want at least 3:\n%s", n, limitedLog)
	}
	if strings.Contains(freeLog, "would stop") || strings.Contains(offLog, "would stop") {
		t.Fatalf("an unlimited or off run logged a would-stop line:\n%s\n%s", freeLog, offLog)
	}
	if eFree.budgetLedgerCount() != 1 || eLimited.budgetLedgerCount() != 1 || eOff.budgetLedgerCount() != 0 {
		t.Fatalf("ledgers: unlimited %d, limited %d, off %d", eFree.budgetLedgerCount(), eLimited.budgetLedgerCount(), eOff.budgetLedgerCount())
	}
}
