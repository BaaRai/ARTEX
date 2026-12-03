package budget

import (
	"errors"
	"math"
	"sort"
	"sync"
	"time"
)

// ErrNegativeUsage is returned for a usage row or seed row with a negative value. Nothing is counted.
var ErrNegativeUsage = errors.New("budget: negative usage value")

// ErrUsed is returned by Seed once the ledger has counted anything.
var ErrUsed = errors.New("budget: seed after the ledger was used")

const (
	maxCrossings    = 64
	maxIntentMeters = 5000
	maxRoundMeters  = 2000
)

// Ledger is the in-memory meter tree of one task: the task, its intents and its planner rounds.
// Intent 0 holds planner spend (not an intent session); intent limits are not applied to it.
type Ledger struct {
	mu        sync.Mutex
	task      Limits
	intent    Limits
	prices    map[string]Prices
	used      bool
	taskMeter meter
	intents   map[int64]*meter
	intentOvf meter
	rounds    map[int]*meter
	roundOvf  meter
	crossings []Crossing
	dropped   int
	seen      map[crossingKey]bool
	taken     int   // crossings already handed out by TakeCrossings
	takenDrop int   // dropped crossings already reported by TakeCrossings
	rejected  int64 // usage rows refused by AddUsage
}

// Crossing is one line passed at one level. Reserve is true for the reserve line.
// At is zero for a crossing found while seeding, because the time of the spend is unknown.
type Crossing struct {
	Level     string
	ID        int64
	Dimension string
	Line      float64
	Reserve   bool
	Spent     float64
	At        time.Time
}

type crossingKey struct {
	level, dim string
	id         int64
	line       float64
}

// SeedRow is one (intent, profile) aggregate of persisted usage rows.
type SeedRow struct {
	IntentID   int64
	Profile    string
	Calls      int64
	Input      int64
	Output     int64
	CacheRead  int64
	CacheWrite int64
	FreshInput int64
	Latency    time.Duration
}

// Overflow is spend folded into one meter after a cap was reached.
type Overflow struct {
	Folded bool
	Spend  Spend
}

// MeterSnapshot is one intent's spend and cost. CostEUR is meaningful only when CostUnknown is false.
type MeterSnapshot struct {
	ID          int64
	Spend       Spend
	CostEUR     float64
	CostUnknown bool
}

// RoundSnapshot is one planner round's spend.
type RoundSnapshot struct {
	Round int
	Spend Spend
}

// Snapshot is a consistent copy of the ledger. Intents and rounds are sorted by id.
type Snapshot struct {
	Task             Spend
	CostEUR          float64
	CostUnknown      bool
	Intents          []MeterSnapshot
	IntentOverflow   Overflow
	Rounds           []RoundSnapshot
	RoundOverflow    Overflow
	Crossings        []Crossing
	CrossingsDropped int
	RowsRejected     int64
}

type meter struct {
	spend     Spend
	byProfile map[string]Spend
	folded    bool // overflow meters only: a cap was reached and spend was folded in
}

// NewLedger creates an empty ledger. task and intent are the own limits of the two levels.
func NewLedger(task, intent Limits) *Ledger {
	return &Ledger{
		task:    task,
		intent:  intent,
		intents: map[int64]*meter{},
		rounds:  map[int]*meter{},
		seen:    map[crossingKey]bool{},
	}
}

// SetPrices replaces the per-profile prices used for cost and cost crossings. The map is copied.
func (l *Ledger) SetPrices(prices map[string]Prices) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prices = make(map[string]Prices, len(prices))
	for name, p := range prices {
		l.prices[name] = p
	}
}

// AddUsage counts one LLM call. A call with negative token counts is rejected, counts nothing and
// is itself counted in RowsRejected. A negative latency is not a token count: it is clamped to zero
// so the call is still counted.
func (l *Ledger) AddUsage(now time.Time, intentID int64, round int, profile string, u Usage) error {
	if u.Input < 0 || u.Output < 0 || u.CacheRead < 0 || u.CacheWrite < 0 {
		l.mu.Lock()
		l.rejected++
		l.mu.Unlock()
		return ErrNegativeUsage
	}
	u.Latency = max(0, u.Latency)
	row := Spend{
		Tokens:     satAdd(u.Input, u.Output),
		Input:      u.Input,
		FreshInput: max(0, u.Input-u.CacheRead-u.CacheWrite),
		Output:     u.Output,
		CacheRead:  u.CacheRead,
		CacheWrite: u.CacheWrite,
		LLMCalls:   1,
		LLMTime:    u.Latency,
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used = true
	im := l.record(intentID, round, profile, row)
	l.checkCrossings(now, intentID, im)
	return nil
}

// AddToolCall counts one tool call of a tool the ARTEX guard wraps.
func (l *Ledger) AddToolCall(now time.Time, intentID int64, round int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.used = true
	im := l.record(intentID, round, "", Spend{ToolCalls: 1})
	l.checkCrossings(now, intentID, im)
}

// Seed adds persisted aggregates to an empty ledger. Crossings found here have no time. A negative
// latency sum is clamped to zero like a live one; any other negative value fails the seed.
func (l *Ledger) Seed(rows []SeedRow, tools map[int64]int64) error {
	for _, r := range rows {
		if r.Calls < 0 || r.Input < 0 || r.Output < 0 || r.CacheRead < 0 || r.CacheWrite < 0 || r.FreshInput < 0 {
			return ErrNegativeUsage
		}
	}
	for _, n := range tools {
		if n < 0 {
			return ErrNegativeUsage
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.used {
		return ErrUsed
	}
	l.used = true
	touched := map[int64]*meter{}
	for _, r := range rows {
		s := Spend{
			Tokens:     satAdd(r.Input, r.Output),
			Input:      r.Input,
			FreshInput: r.FreshInput,
			Output:     r.Output,
			CacheRead:  r.CacheRead,
			CacheWrite: r.CacheWrite,
			LLMCalls:   r.Calls,
			LLMTime:    max(0, r.Latency),
		}
		l.taskMeter.add(r.Profile, s)
		if im := l.intentMeter(r.IntentID); im != nil {
			im.add(r.Profile, s)
			touched[r.IntentID] = im
		} else {
			l.intentOvf.add(r.Profile, s)
			l.intentOvf.folded = true
		}
	}
	for id, n := range tools {
		l.taskMeter.add("", Spend{ToolCalls: n})
		if im := l.intentMeter(id); im != nil {
			im.add("", Spend{ToolCalls: n})
			touched[id] = im
		} else {
			l.intentOvf.add("", Spend{ToolCalls: n})
			l.intentOvf.folded = true
		}
	}
	l.checkCrossings(time.Time{}, 0, nil)
	for _, id := range sortedIDs(touched) {
		l.checkCrossings(time.Time{}, id, touched[id])
	}
	return nil
}

// Snapshot returns a consistent copy of the ledger.
func (l *Ledger) Snapshot() Snapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	cost, known := l.meterCost(&l.taskMeter)
	snap := Snapshot{
		Task:             l.taskMeter.spend,
		CostEUR:          cost,
		CostUnknown:      !known,
		IntentOverflow:   Overflow{Folded: l.intentOvf.folded, Spend: l.intentOvf.spend},
		RoundOverflow:    Overflow{Folded: l.roundOvf.folded, Spend: l.roundOvf.spend},
		Crossings:        append([]Crossing(nil), l.crossings...),
		CrossingsDropped: l.dropped,
		RowsRejected:     l.rejected,
	}
	for _, id := range sortedIDs(l.intents) {
		m := l.intents[id]
		c, k := l.meterCost(m)
		snap.Intents = append(snap.Intents, MeterSnapshot{ID: id, Spend: m.spend, CostEUR: c, CostUnknown: !k})
	}
	for _, r := range sortedRounds(l.rounds) {
		snap.Rounds = append(snap.Rounds, RoundSnapshot{Round: r, Spend: l.rounds[r].spend})
	}
	return snap
}

// TakeCrossings returns the crossings recorded since the previous call, oldest first, and the number
// of crossings dropped at the cap since the previous call. Each crossing is handed out once, so a
// caller that logs them logs each one once. The snapshot still holds all of them. The first call
// also returns the crossings found while seeding.
func (l *Ledger) TakeCrossings() (fresh []Crossing, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fresh = append(fresh, l.crossings[l.taken:]...)
	l.taken = len(l.crossings)
	dropped = l.dropped - l.takenDrop
	l.takenDrop = l.dropped
	return fresh, dropped
}

// record adds a row to the task, its intent and its round. It returns the intent meter, or nil when
// the intent is folded into the overflow meter (no per-intent crossings for it).
func (l *Ledger) record(intentID int64, round int, profile string, s Spend) *meter {
	l.taskMeter.add(profile, s)
	im := l.intentMeter(intentID)
	if im != nil {
		im.add(profile, s)
	} else {
		l.intentOvf.add(profile, s)
		l.intentOvf.folded = true
	}
	if rm := l.roundMeter(round); rm != nil {
		rm.add(profile, s)
	} else {
		l.roundOvf.add(profile, s)
		l.roundOvf.folded = true
	}
	return im
}

func (l *Ledger) intentMeter(id int64) *meter {
	if m, ok := l.intents[id]; ok {
		return m
	}
	if len(l.intents) >= maxIntentMeters {
		return nil
	}
	m := &meter{}
	l.intents[id] = m
	return m
}

func (l *Ledger) roundMeter(round int) *meter {
	if m, ok := l.rounds[round]; ok {
		return m
	}
	if len(l.rounds) >= maxRoundMeters {
		return nil
	}
	m := &meter{}
	l.rounds[round] = m
	return m
}

// checkCrossings tests the task level and, for a real intent, the intent level. The intent limit is
// Effective(own intent, task remaining, task reserve). Cost lines are skipped while cost is unknown.
func (l *Ledger) checkCrossings(now time.Time, intentID int64, im *meter) {
	taskCost, taskKnown := l.meterCost(&l.taskMeter)
	l.crossLevel(now, "task", 0, l.task, l.taskMeter.spend, taskCost, taskKnown)
	if intentID == 0 || im == nil {
		return
	}
	remaining := Limits{
		Tokens:    subInt(l.task.Tokens, l.taskMeter.spend.Tokens),
		LLMCalls:  subInt(l.task.LLMCalls, l.taskMeter.spend.LLMCalls),
		ToolCalls: subInt(l.task.ToolCalls, l.taskMeter.spend.ToolCalls),
		CostEUR:   subFloat(l.task.CostEUR, taskCost),
	}
	eff := Effective(l.intent, remaining, Reserve(l.task))
	imCost, imKnown := l.meterCost(im)
	l.crossLevel(now, "intent", intentID, eff, im.spend, imCost, taskKnown && imKnown)
}

func (l *Ledger) crossLevel(now time.Time, level string, id int64, eff Limits, s Spend, cost float64, costKnown bool) {
	l.cross(now, level, id, "tokens", float64(eff.Tokens), float64(s.Tokens), reserveOf(float64(eff.Tokens), reserveTokensFloor))
	l.cross(now, level, id, "llm_calls", float64(eff.LLMCalls), float64(s.LLMCalls), reserveOf(float64(eff.LLMCalls), reserveCallsFloor))
	l.cross(now, level, id, "tool_calls", float64(eff.ToolCalls), float64(s.ToolCalls), reserveOf(float64(eff.ToolCalls), reserveCallsFloor))
	if costKnown {
		l.cross(now, level, id, "cost_eur", eff.CostEUR, cost, reserveOf(eff.CostEUR, 0))
	}
}

// cross records the 100 % line and the reserve line, each once per (level, id, dimension, line).
// A limit at or below its reserve has no reserve line: it would sit at zero and "cross" with no spend.
func (l *Ledger) cross(now time.Time, level string, id int64, dim string, limit, spent, reserve float64) {
	if math.IsInf(limit, 1) || limit >= unlimitedFloat {
		return
	}
	type line struct {
		at      float64
		reserve bool
	}
	lines := []line{{limit, false}}
	if limit-reserve > 0 {
		lines = append(lines, line{limit - reserve, true})
	}
	for _, ln := range lines {
		if spent < ln.at {
			continue
		}
		k := crossingKey{level: level, dim: dim, id: id, line: ln.at}
		if l.seen[k] {
			continue
		}
		l.seen[k] = true
		if len(l.crossings) >= maxCrossings {
			l.dropped++
			continue
		}
		l.crossings = append(l.crossings, Crossing{Level: level, ID: id, Dimension: dim, Line: ln.at, Reserve: ln.reserve, Spent: spent, At: now})
	}
}

// meterCost prices the meter's profiles in name order. known is false if any profile with usage
// cannot be priced; the sum then covers the priced profiles only.
func (l *Ledger) meterCost(m *meter) (float64, bool) {
	names := make([]string, 0, len(m.byProfile))
	for name := range m.byProfile {
		names = append(names, name)
	}
	sort.Strings(names)
	total, known := 0.0, true
	for _, name := range names {
		s := m.byProfile[name]
		fresh := s.FreshInput
		eur, ok := Price(&fresh, s.Output, s.CacheRead, s.CacheWrite, l.prices[name])
		if !ok {
			known = false
			continue
		}
		total += eur
	}
	return total, known
}

// add adds s to the meter. Per-profile buckets are kept only for rows with calls, so tool calls never
// create a profile entry.
func (m *meter) add(profile string, s Spend) {
	m.spend = m.spend.plus(s)
	if s.LLMCalls == 0 {
		return
	}
	if m.byProfile == nil {
		m.byProfile = map[string]Spend{}
	}
	m.byProfile[profile] = m.byProfile[profile].plus(s)
}

func (s Spend) plus(o Spend) Spend {
	return Spend{
		Tokens:     satAdd(s.Tokens, o.Tokens),
		Input:      satAdd(s.Input, o.Input),
		FreshInput: satAdd(s.FreshInput, o.FreshInput),
		Output:     satAdd(s.Output, o.Output),
		CacheRead:  satAdd(s.CacheRead, o.CacheRead),
		CacheWrite: satAdd(s.CacheWrite, o.CacheWrite),
		LLMCalls:   satAdd(s.LLMCalls, o.LLMCalls),
		ToolCalls:  satAdd(s.ToolCalls, o.ToolCalls),
		LLMTime:    s.LLMTime + o.LLMTime,
	}
}

// satAdd adds two non-negative counters and saturates instead of wrapping.
func satAdd(a, b int64) int64 {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func sortedIDs[V any](m map[int64]V) []int64 {
	ids := make([]int64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func sortedRounds(m map[int]*meter) []int {
	rs := make([]int, 0, len(m))
	for r := range m {
		rs = append(rs, r)
	}
	sort.Ints(rs)
	return rs
}
