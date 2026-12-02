package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newStallTestTask provisions a manager, two chain profiles and a task with
// rotation off (escalation must be independent of it); helpers cover the tool
// ledger, fact recording and the escalation setting.
func newStallTestTask(t *testing.T, tag string) (*Manager, *Task, int64, int64, func(int)) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	save := func(p string) int64 {
		id, err := m.pg.SaveProfile(&db.LLMProfile{
			Name:    fmt.Sprintf("stall-%s-%s-%d", p, tag, time.Now().UnixNano()),
			Format:  "openai",
			BaseURL: "http://127.0.0.1:1/v1",
			Model:   "test",
			APIKey:  "test-key",
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	baseID, escID := save("base"), save("esc")
	task, err := m.CreateTaskWithOptions("stall "+tag, "verify dispatch pin under stall", db.TaskCreateOptions{
		LLMProfileIDs: []int64{baseID, escID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Shared-DB hygiene: the escalation setting and these profiles must not
	// leak into later tests. Cleanups run LIFO, so the task/profile deletes
	// (registered after m.Close's) see an open pool and drop the task chain
	// before the profiles.
	priorSetting, hadPrior, _ := m.pg.GetSetting(stallEscalateSettingKey)
	t.Cleanup(func() {
		if hadPrior {
			_ = m.pg.SetSetting(stallEscalateSettingKey, priorSetting)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, stallEscalateSettingKey)
		}
	})
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteProfile(baseID)
		_ = m.pg.DeleteProfile(escID)
	})
	taskNum, err := parseTaskID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	addToolActions := func(n int) {
		for i := 0; i < n; i++ {
			if err := m.pg.InsertToolUsage(&db.ToolUsage{
				ToolKey:       "Bash",
				AgentKey:      "worker",
				TaskID:        taskNum,
				ExplorationID: task.ExpID,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return m, task, baseID, escID, addToolActions
}

func (m *Manager) recordTestFact(t *testing.T, task *Task) {
	t.Helper()
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "fresh fact"}, 0, "confirmed", "worker-test", nil); err != nil {
		t.Fatal(err)
	}
}

// P0-B, off by default: an unset escalation setting never pins a dispatch, and
// turning the setting on mid-run arms immediately from the already-accumulated
// streak (no restart, no new action required).
func TestStallEscalationToggle(t *testing.T) {
	m, task, _, escID, addToolActions := newStallTestTask(t, "toggle")
	e := NewEngine(m)
	pinOf := func() (int64, bool) {
		_, work, cancel, ok := e.intentWorkContext(context.Background(), task)
		if !ok {
			t.Fatal("intentWorkContext failed")
		}
		defer cancel(nil)
		return llmProfilePinFrom(work)
	}

	addToolActions(stallEscalateThreshold)
	if got, pinned := pinOf(); pinned {
		t.Fatalf("feature off: dispatch pinned %d, want no pin", got)
	}

	if err := m.pg.SetSetting(stallEscalateSettingKey, strconv.FormatInt(escID, 10)); err != nil {
		t.Fatal(err)
	}
	if got, pinned := pinOf(); !pinned || got != escID {
		t.Fatalf("after enable: pin = (%d, %v), want (%d, true)", got, pinned, escID)
	}
}

// P0-B, threshold/reset/membership: exactly stallEscalateThreshold-1 fact-free
// tool actions do not arm; the one that reaches the threshold does; a further
// fact-free batch keeps it alive; a newly recorded fact resets the streak; and
// an escalation profile outside the task's ready chain never pins (the same
// rule per-intent rotation pins obey).
func TestStallEscalationBoundaryAndReset(t *testing.T) {
	m, task, _, escID, addToolActions := newStallTestTask(t, "boundary")
	offChainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:    fmt.Sprintf("stall-offchain-%d", time.Now().UnixNano()),
		Format:  "openai",
		BaseURL: "http://127.0.0.1:1/v1",
		Model:   "test",
		APIKey:  "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(offChainID) })
	if err := m.pg.SetSetting(stallEscalateSettingKey, strconv.FormatInt(escID, 10)); err != nil {
		t.Fatal(err)
	}

	e := NewEngine(m)
	pinOf := func(want string) (int64, bool) {
		_, work, cancel, ok := e.intentWorkContext(context.Background(), task)
		if !ok {
			t.Fatalf("%s: intentWorkContext failed", want)
		}
		defer cancel(nil)
		return llmProfilePinFrom(work)
	}

	// No tools yet, no facts: nothing escalates.
	if got, pinned := pinOf("start"); pinned {
		t.Fatalf("start: unexpected pin %d", got)
	}

	// Exactly threshold - 1 actions: still below.
	addToolActions(stallEscalateThreshold - 1)
	if got, pinned := pinOf("below"); pinned {
		t.Fatalf("below threshold (%d actions): pinned %d, want none", stallEscalateThreshold-1, got)
	}

	// The one action that reaches the threshold arms the escalation.
	addToolActions(1)
	if got, pinned := pinOf("at-threshold"); !pinned || got != escID {
		t.Fatalf("at threshold: pin = (%d, %v), want (%d, true)", got, pinned, escID)
	}

	// A further fact-free batch keeps the escalation alive.
	addToolActions(5)
	if got, pinned := pinOf("still-stalled"); !pinned || got != escID {
		t.Fatalf("still stalled: pin = (%d, %v), want (%d, true)", got, pinned, escID)
	}

	// A new recorded fact resets the streak: the plain dispatch returns.
	m.recordTestFact(t, task)
	if got, pinned := pinOf("after-fact"); pinned {
		t.Fatalf("after new fact: pin %d, want none", got)
	}

	// Escalation profile outside the task chain: stall alone does not pin.
	if err := m.pg.SetSetting(stallEscalateSettingKey, strconv.FormatInt(offChainID, 10)); err != nil {
		t.Fatal(err)
	}
	addToolActions(stallEscalateThreshold)
	if got, pinned := pinOf("off-chain"); pinned {
		t.Fatalf("off-chain escalation profile: pin %d, want none", got)
	}
}

// Stall metering is best-effort: with no manager (unit engines) or for
// non-numeric task ids the lookup returns 0 instead of panicking.
func TestStallEscalatedProfileDegenerateInputs(t *testing.T) {
	e := NewEngine(nil)
	cases := []*Task{
		nil,
		{ID: "abc"},
		{ID: "7", ExpID: 7},
	}
	for _, tk := range cases {
		if got := e.stallEscalatedProfile(tk); got != 0 {
			t.Fatalf("stallEscalatedProfile(%+v) = %d, want 0", tk, got)
		}
	}
}
