package server

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func newFakeScheduler(t *testing.T, store *fakeSchedStore) *Scheduler {
	t.Helper()
	sqlDB := sql.OpenDB(store)
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &Scheduler{pg: &db.DB{DB: sqlDB}}
}

// consumedStore holds one event of each kind, all of them already fired.
func consumedStore() *fakeSchedStore {
	return &fakeSchedStore{
		state: map[string]string{
			schedKeyLastFinding:    "41",
			schedKeyFiredGoals:     "[41]",
			schedKeyFiredTimeouts:  "[41]",
			schedKeyLastToolCall:   "41",
			schedKeyLastTaskCreate: "41",
		},
		findings: []int64{41},
		goals:    []int64{41},
		timeouts: []int64{41},
		calls:    []int64{41},
		tasks:    []fakeSchedTask{{id: 41}},
	}
}

// A failed read of the persisted state says nothing about what already fired. It
// must skip the scan: read as an empty state, it replays every past event. The
// scheduler here has no Server, so any attempt to fire a run would panic.
func TestSchedulerDoesNotReplayWhenStateReadFails(t *testing.T) {
	trigger := []*db.AgentTrigger{{
		AgentKey: "agent", OnFinding: true, OnGoalMet: true, OnTaskTimeout: true,
		OnToolCall: true, OnTaskCreate: true, ToolNames: []string{"Bash"},
	}}
	for name, fire := range map[string]func(*Scheduler, []*db.AgentTrigger){
		"finding":     (*Scheduler).fireFindings,
		"goal":        (*Scheduler).fireGoals,
		"timeout":     (*Scheduler).fireTaskTimeouts,
		"tool call":   (*Scheduler).fireToolCalls,
		"task create": (*Scheduler).fireTaskCreates,
	} {
		t.Run(name, func(t *testing.T) {
			store := consumedStore()
			want := maps.Clone(store.state)
			sc := newFakeScheduler(t, store)

			store.stateErr = errors.New("connection reset")
			fire(sc, trigger)
			store.stateErr = nil
			fire(sc, trigger)

			if !maps.Equal(store.state, want) {
				t.Fatalf("state = %v, want %v", store.state, want)
			}
		})
	}
}

// Seeding must only fill in a state known to be missing. After a failed read, it
// would move a saved watermark past events that have not fired yet.
func TestSchedulerInitKeepsStateItCannotRead(t *testing.T) {
	store := consumedStore()
	store.findings = append(store.findings, 42)
	want := maps.Clone(store.state)
	store.stateErr = errors.New("connection reset")
	sc := newFakeScheduler(t, store)

	if sc.init() {
		t.Fatal("init reported success although no state could be read")
	}
	if !maps.Equal(store.state, want) {
		t.Fatalf("state = %v, want %v", store.state, want)
	}
}

// On a first start, a seed taken from a failed event query would be empty and the
// next scan would fire for the whole history. Nothing is saved until it succeeds.
func TestSchedulerInitRetriesAfterFailedEventQuery(t *testing.T) {
	store := consumedStore()
	want := maps.Clone(store.state)
	store.state = map[string]string{}
	store.eventErr = errors.New("connection reset")
	sc := newFakeScheduler(t, store)

	if sc.init() {
		t.Fatal("init reported success although the events could not be read")
	}
	if len(store.state) != 0 {
		t.Fatalf("state = %v, want none", store.state)
	}

	store.eventErr = nil
	if !sc.init() {
		t.Fatal("init failed once the events could be read")
	}
	if !maps.Equal(store.state, want) {
		t.Fatalf("state = %v, want %v", store.state, want)
	}
}

// Interval triggers do not depend on the event state: they keep firing while init
// is being retried, and the event scans wait.
func TestSchedulerFiresIntervalsBeforeSeeding(t *testing.T) {
	store := consumedStore()
	store.state = map[string]string{}
	store.triggers = [][]driver.Value{{
		int64(1), "agent", true, int64(60),
		true, true, true, true, true,
		"", "", "", "", "", "",
		"", nil,
		nil, nil, nil, nil, nil,
	}}
	sc := newFakeScheduler(t, store)
	sc.s = &Server{m: &Manager{}} // without a database, a started run is dropped

	sc.step(false)

	if len(store.execs) != 1 || !strings.Contains(store.execs[0], "UPDATE agent_triggers SET last_fire") {
		t.Fatalf("writes = %q, want only the interval trigger's last_fire", store.execs)
	}
}

// A malformed state must skip the scan like an unreadable one. A legitimate empty
// state, 0 or [], must not.
func TestSchedulerRejectsMalformedState(t *testing.T) {
	store := &fakeSchedStore{state: map[string]string{}}
	sc := newFakeScheduler(t, store)
	for raw, want := range map[string]bool{"0": true, "41": true, "-1": false, "null": false, "x": false} {
		store.state["watermark"] = raw
		if _, ok := sc.watermark("watermark"); ok != want {
			t.Errorf("watermark %s: ok = %v, want %v", raw, ok, want)
		}
	}
	for raw, want := range map[string]bool{
		"[]": true, "[41]": true,
		"null": false, "[null]": false, "[0]": false, "[41,-1]": false, "{}": false,
	} {
		store.state["fired"] = raw
		if _, ok := sc.firedSet("fired"); ok != want {
			t.Errorf("fired set %s: ok = %v, want %v", raw, ok, want)
		}
	}
}
