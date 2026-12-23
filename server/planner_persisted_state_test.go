package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// A task paused (or queued, or finished) directly in the database, the
// emergency stop from #2035, must not keep getting planning rounds from a
// process whose in-memory lifecycle and engine pause barrier never saw the
// change. The planner gate has to consult the persisted task state, not only
// the in-memory copies. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestPlannerRespectsPersistedTaskState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate string
	}{
		{"paused in db", `UPDATE tasks SET paused=true WHERE id=$1`},
		{"queued in db", `UPDATE tasks SET queued=true WHERE id=$1`},
		{"terminal in db", `UPDATE tasks SET status='done' WHERE id=$1`},
		{"paused status in db", `UPDATE tasks SET status='paused' WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, task, e := planningLoopFixture(t)
			// Persist the stop behind the running process's back: no engine
			// pause barrier, no lifecycle update.
			if _, err := m.pg.Exec(tc.mutate, mustTaskID(t, task.ID)); err != nil {
				t.Fatal(err)
			}
			if e.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
				t.Fatal("fixture premise broken: in-memory state already knows about the stop")
			}
			provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("No step generated."), "end_turn", nil
			}}
			p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
			p.SetNonStreaming(func() bool { return true })
			w, _ := fixtureWorker(t)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
			e.Run(t.Context(), task)
			task.Notify()
			time.Sleep(400 * time.Millisecond)
			e.StopTask(task.ID)
			if provider.calls.Load() != 0 {
				t.Fatalf("planner ran %d rounds for a task stopped in the database", provider.calls.Load())
			}
		})
	}
}
