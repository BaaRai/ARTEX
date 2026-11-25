package budget

import (
	"errors"
	"math"
	"testing"
	"time"
)

var t0 = time.Unix(1_700_000_000, 0)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-12 }

type fixtureRow struct {
	intent  int64
	round   int
	profile string
	u       Usage
}

// fixtureRows: cache buckets inside input, one row with buckets reported separately (input < read+write),
// a zero-usage error row, two profiles, two intents and planner rows (intent 0).
func fixtureRows() []fixtureRow {
	ms := time.Millisecond
	return []fixtureRow{
		{1, 1, "alpha", Usage{Input: 1000, Output: 200, CacheRead: 300, CacheWrite: 100, Latency: 150 * ms}},
		{1, 1, "alpha", Usage{Input: 50, Output: 10, Latency: 40 * ms}},
		{1, 2, "alpha", Usage{Input: 100, Output: 20, CacheRead: 300, CacheWrite: 50, Latency: 90 * ms}},
		{1, 2, "alpha", Usage{Latency: 30 * ms}},
		{2, 1, "beta", Usage{Input: 400, Output: 80, Latency: 200 * ms}},
		{0, 3, "alpha", Usage{Input: 200, Output: 40, CacheRead: 100, Latency: 60 * ms}},
	}
}

func fixtureLedger(t *testing.T, prices map[string]Prices) *Ledger {
	t.Helper()
	l := NewLedger(Unlimited, Unlimited)
	l.SetPrices(prices)
	for _, r := range fixtureRows() {
		if err := l.AddUsage(t0, r.intent, r.round, r.profile, r.u); err != nil {
			t.Fatal(err)
		}
	}
	l.AddToolCall(t0, 1, 1)
	l.AddToolCall(t0, 1, 1)
	l.AddToolCall(t0, 2, 1)
	return l
}

func TestLedgerMatchesUsageFixture(t *testing.T) {
	prices := map[string]Prices{
		"alpha": {Input: 2, Output: 4, CacheRead: 0.2, CacheWrite: 2.5},
		"beta":  {Input: 1, Output: 1},
	}
	snap := fixtureLedger(t, prices).Snapshot()

	want := Spend{Tokens: 2100, Input: 1750, FreshInput: 1150, Output: 350, CacheRead: 700, CacheWrite: 150, LLMCalls: 6, ToolCalls: 3, LLMTime: 570 * time.Millisecond}
	if snap.Task != want {
		t.Fatalf("task spend\n got %+v\nwant %+v", snap.Task, want)
	}
	if clampOfSums := int64(1750 - 700 - 150); snap.Task.FreshInput == clampOfSums {
		t.Fatalf("fresh input must be the per-row sum, not the clamp of sums (%d)", clampOfSums)
	}

	intents := map[int64]Spend{}
	for _, m := range snap.Intents {
		intents[m.ID] = m.Spend
	}
	if got := intents[1]; got.Tokens != 1380 || got.LLMCalls != 4 || got.FreshInput != 650 || got.ToolCalls != 2 {
		t.Fatalf("intent 1: %+v", got)
	}
	if got := intents[2]; got.Tokens != 480 || got.LLMCalls != 1 || got.FreshInput != 400 || got.ToolCalls != 1 {
		t.Fatalf("intent 2: %+v", got)
	}
	if got := intents[0]; got.Tokens != 240 || got.FreshInput != 100 || got.LLMCalls != 1 {
		t.Fatalf("planner intent 0: %+v", got)
	}

	rounds := map[int]int64{}
	for _, r := range snap.Rounds {
		rounds[r.Round] = r.Spend.Tokens
	}
	if rounds[1] != 1740 || rounds[2] != 120 || rounds[3] != 240 {
		t.Fatalf("round tokens: %+v", rounds)
	}

	wantCost := 0.003095 + 0.00048
	if snap.CostUnknown || !near(snap.CostEUR, wantCost) {
		t.Fatalf("task cost = %v (unknown %v), want %v", snap.CostEUR, snap.CostUnknown, wantCost)
	}
	for _, m := range snap.Intents {
		if m.ID == 1 && (m.CostUnknown || !near(m.CostEUR, 0.002715)) {
			t.Fatalf("intent 1 cost = %v (unknown %v)", m.CostEUR, m.CostUnknown)
		}
	}
}

func TestLedgerCostUnknownWithoutPrice(t *testing.T) {
	// beta has no price row: its usage is unknown, alpha stays priced.
	snap := fixtureLedger(t, map[string]Prices{"alpha": {Input: 2, Output: 4, CacheRead: 0.2, CacheWrite: 2.5}}).Snapshot()
	if !snap.CostUnknown {
		t.Fatal("unpriced used profile must make the task cost unknown")
	}
	for _, m := range snap.Intents {
		if m.ID == 2 && !m.CostUnknown {
			t.Fatal("intent 2 (beta only) must be unknown")
		}
		if m.ID == 1 && m.CostUnknown {
			t.Fatal("intent 1 (alpha only) must stay priced")
		}
	}
}

func TestLedgerRejectsNegativeUsageAndKeepsState(t *testing.T) {
	l := NewLedger(Unlimited, Unlimited)
	if err := l.AddUsage(t0, 1, 1, "alpha", Usage{Input: -1}); !errors.Is(err, ErrNegativeUsage) {
		t.Fatalf("err = %v, want ErrNegativeUsage", err)
	}
	if got := l.Snapshot().Task; got != (Spend{}) {
		t.Fatalf("rejected row changed state: %+v", got)
	}
}

func TestSeedMatchesLiveCounting(t *testing.T) {
	live := fixtureLedger(t, nil).Snapshot()

	seeded := NewLedger(Unlimited, Unlimited)
	rows := []SeedRow{
		{IntentID: 1, Profile: "alpha", Calls: 4, Input: 1150, Output: 230, CacheRead: 600, CacheWrite: 150, FreshInput: 650, Latency: 310 * time.Millisecond},
		{IntentID: 2, Profile: "beta", Calls: 1, Input: 400, Output: 80, FreshInput: 400, Latency: 200 * time.Millisecond},
		{IntentID: 0, Profile: "alpha", Calls: 1, Input: 200, Output: 40, CacheRead: 100, FreshInput: 100, Latency: 60 * time.Millisecond},
	}
	if err := seeded.Seed(rows, map[int64]int64{1: 2, 2: 1}); err != nil {
		t.Fatal(err)
	}
	got := seeded.Snapshot()
	if got.Task != live.Task {
		t.Fatalf("seeded task %+v, live %+v", got.Task, live.Task)
	}
	if err := seeded.Seed(rows, nil); !errors.Is(err, ErrUsed) {
		t.Fatalf("second seed err = %v, want ErrUsed", err)
	}
}

func TestMeterCapsFoldIntoOverflow(t *testing.T) {
	l := NewLedger(Unlimited, Unlimited)
	for id := int64(1); id <= maxIntentMeters+1; id++ {
		l.AddToolCall(t0, id, 0)
	}
	snap := l.Snapshot()
	if len(snap.Intents) != maxIntentMeters {
		t.Fatalf("intent meters = %d, want %d", len(snap.Intents), maxIntentMeters)
	}
	if !snap.IntentOverflow.Folded || snap.IntentOverflow.Spend.ToolCalls != 1 {
		t.Fatalf("intent overflow = %+v", snap.IntentOverflow)
	}
	if snap.Task.ToolCalls != maxIntentMeters+1 {
		t.Fatalf("task tool calls = %d", snap.Task.ToolCalls)
	}
}

func TestCrossingOnce(t *testing.T) {
	task := Unlimited
	task.Tokens = 100_000

	t.Run("task line", func(t *testing.T) {
		// Planner rows (intent 0) are checked against the task limit only. Reserve line: 100 000 - 20 000.
		l := NewLedger(task, Unlimited)
		add := func(n int64) {
			t.Helper()
			if err := l.AddUsage(t0, 0, 1, "alpha", Usage{Input: n}); err != nil {
				t.Fatal(err)
			}
		}
		add(79_999)
		if n := len(l.Snapshot().Crossings); n != 0 {
			t.Fatalf("under the reserve line: %d crossings", n)
		}
		add(1)
		if n := len(l.Snapshot().Crossings); n != 1 {
			t.Fatalf("reaching the reserve line: %d crossings, want 1", n)
		}
		add(19_999)
		if n := len(l.Snapshot().Crossings); n != 1 {
			t.Fatalf("one token under the limit: %d crossings, want 1", n)
		}
		add(1)
		if n := len(l.Snapshot().Crossings); n != 2 {
			t.Fatalf("reaching the limit: %d crossings, want 2", n)
		}
		add(5_000)
		snap := l.Snapshot()
		if len(snap.Crossings) != 2 || snap.CrossingsDropped != 0 {
			t.Fatalf("further spend recorded crossings: %d, dropped %d", len(snap.Crossings), snap.CrossingsDropped)
		}
		if snap.Crossings[0].Line != 80_000 || !snap.Crossings[0].Reserve || snap.Crossings[1].Line != 100_000 || snap.Crossings[1].Reserve {
			t.Fatalf("crossing lines: %+v", snap.Crossings)
		}
		if snap.Crossings[0].At.IsZero() {
			t.Fatal("live crossing must carry its time")
		}
	})

	t.Run("intent line", func(t *testing.T) {
		intent := Unlimited
		intent.Tokens = 100_000
		l := NewLedger(Unlimited, intent)
		if err := l.AddUsage(t0, 7, 1, "alpha", Usage{Input: 80_000}); err != nil {
			t.Fatal(err)
		}
		if err := l.AddUsage(t0, 7, 1, "alpha", Usage{Input: 19_999}); err != nil {
			t.Fatal(err)
		}
		if n := len(l.Snapshot().Crossings); n != 1 {
			t.Fatalf("intent reserve line: %d crossings, want 1", n)
		}
		if err := l.AddUsage(t0, 7, 1, "alpha", Usage{Input: 1}); err != nil {
			t.Fatal(err)
		}
		if err := l.AddUsage(t0, 7, 1, "alpha", Usage{Input: 1}); err != nil {
			t.Fatal(err)
		}
		snap := l.Snapshot()
		if len(snap.Crossings) != 2 || snap.Crossings[1].ID != 7 || snap.Crossings[1].Level != "intent" {
			t.Fatalf("intent crossings: %+v", snap.Crossings)
		}
	})

	t.Run("65th dropped and counted", func(t *testing.T) {
		intent := Unlimited
		intent.ToolCalls = 1 // lines 1 and 0 (reserve exhausted): two crossings per intent
		l := NewLedger(Unlimited, intent)
		for id := int64(1); id <= 40; id++ {
			l.AddToolCall(t0, id, 1)
		}
		snap := l.Snapshot()
		if len(snap.Crossings) != maxCrossings || snap.CrossingsDropped != 80-maxCrossings {
			t.Fatalf("kept %d, dropped %d", len(snap.Crossings), snap.CrossingsDropped)
		}
	})
}

func TestTakeCrossingsReportsEachOnce(t *testing.T) {
	task := Unlimited
	task.Tokens = 100_000
	l := NewLedger(task, Unlimited)
	if fresh, dropped := l.TakeCrossings(); len(fresh) != 0 || dropped != 0 {
		t.Fatalf("empty ledger: %v, %d", fresh, dropped)
	}
	add := func(n int64) {
		t.Helper()
		if err := l.AddUsage(t0, 0, 1, "alpha", Usage{Input: n}); err != nil {
			t.Fatal(err)
		}
	}
	add(80_000)
	fresh, _ := l.TakeCrossings()
	if len(fresh) != 1 || !fresh[0].Reserve || fresh[0].Line != 80_000 {
		t.Fatalf("first take: %+v", fresh)
	}
	if again, _ := l.TakeCrossings(); len(again) != 0 {
		t.Fatalf("a crossing was handed out twice: %+v", again)
	}
	add(20_000)
	fresh, _ = l.TakeCrossings()
	if len(fresh) != 1 || fresh[0].Reserve || fresh[0].Line != 100_000 {
		t.Fatalf("second take: %+v", fresh)
	}
	// the snapshot still holds both
	if n := len(l.Snapshot().Crossings); n != 2 {
		t.Fatalf("snapshot crossings = %d, want 2", n)
	}
}

func TestTakeCrossingsCountsDropped(t *testing.T) {
	intent := Unlimited
	intent.ToolCalls = 1 // two crossings per intent
	l := NewLedger(Unlimited, intent)
	for id := int64(1); id <= 40; id++ {
		l.AddToolCall(t0, id, 1)
	}
	fresh, dropped := l.TakeCrossings()
	if len(fresh) != maxCrossings || dropped != 80-maxCrossings {
		t.Fatalf("took %d, dropped %d", len(fresh), dropped)
	}
	if fresh, dropped := l.TakeCrossings(); len(fresh) != 0 || dropped != 0 {
		t.Fatalf("second take: %d, %d", len(fresh), dropped)
	}
}

func TestTakeCrossingsAfterSeedCountsTheSeededOnes(t *testing.T) {
	task := Unlimited
	task.Tokens = 1_000
	l := NewLedger(task, Unlimited)
	if err := l.Seed([]SeedRow{{Calls: 1, Input: 1_500, FreshInput: 1_500}}, nil); err != nil {
		t.Fatal(err)
	}
	fresh, dropped := l.TakeCrossings()
	if len(fresh) != 2 || dropped != 0 {
		t.Fatalf("seeded crossings: %+v, %d", fresh, dropped)
	}
	for _, c := range fresh {
		if !c.At.IsZero() {
			t.Fatalf("a seeded crossing has no time: %+v", c)
		}
	}
}
