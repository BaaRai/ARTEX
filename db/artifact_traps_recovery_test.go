package db

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestArtifactTrapRestartAndReplay(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("durable trap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "review artifact"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("b", 64)
	fact, inserted, err := store.AddArtifactTrapFact(map[string]any{"summary": "loader executed", "trap_sha256": hash}, "worker", nil, NodeLink{From: intent, Rel: RelYields})
	if err != nil || !inserted {
		t.Fatalf("record fact: %d %v %v", fact, inserted, err)
	}
	// No engine callback is run. A new database handle models restart recovery.
	recovered, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	got, err := recovered.GetTask(task.ID)
	if err != nil || got == nil || !got.Paused {
		t.Fatalf("restart lost pause: %+v %v", got, err)
	}
	replay := func() {
		t.Helper()
		id, inserted, err := recovered.Exploration(task.ExplorationID).AddArtifactTrapFact(map[string]any{"summary": "replayed fact", "trap_sha256": hash}, "worker", nil)
		if err != nil || inserted || id <= 0 {
			t.Fatalf("replay: %d %v %v", id, inserted, err)
		}
	}
	replay()
	got, err = recovered.GetTask(task.ID)
	if err != nil || got == nil || !got.Paused {
		t.Fatalf("replay lost initial pause: %+v %v", got, err)
	}
	if err := recovered.SetPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	replay()
	got, err = recovered.GetTask(task.ID)
	if err != nil || got == nil || got.Paused {
		t.Fatalf("replay overwrote resume: %+v %v", got, err)
	}
	var linked bool
	if err := recovered.QueryRow("SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4)", task.ExplorationID, intent, RelYields, fact).Scan(&linked); err != nil || !linked {
		t.Fatalf("restart lost trap fact link: %v %v", linked, err)
	}
	var linkedFact int64
	if err := recovered.QueryRow(`SELECT fact_id FROM task_artifact_traps WHERE task_id=$1 AND sha256=$2`, task.ID, hash).Scan(&linkedFact); err != nil || linkedFact != fact {
		t.Fatalf("original fact link: %d %v", linkedFact, err)
	}
}

func TestArtifactTrapPauseFailureRollsBackFact(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("trap rollback", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)
	store := d.Exploration(task.ExplorationID)
	intent, err := store.AddIntent(map[string]any{"summary": "review artifact"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("trap_pause_failure_%d", task.ID)
	_, err = d.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test pause failure'; END $$;
CREATE TRIGGER %s BEFORE UPDATE ON tasks FOR EACH ROW WHEN (NEW.id=%d AND NEW.paused) EXECUTE FUNCTION %s()`, name, name, task.ID, name))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(fmt.Sprintf(`DROP TRIGGER %s ON tasks; DROP FUNCTION %s()`, name, name))
	hash := strings.Repeat("c", 64)
	_, _, err = store.AddArtifactTrapFact(map[string]any{"summary": "must roll back", "trap_sha256": hash}, "worker", nil, NodeLink{From: intent, Rel: RelYields})
	if err == nil {
		t.Fatal("accepted a failed pause")
	}
	var facts, traps, edges int
	if err := d.QueryRow("SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3", task.ExplorationID, intent, RelYields).Scan(&edges); err != nil || edges != 0 {
		t.Fatalf("partial trap edge persisted: count=%d err=%v", edges, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND payload->>'trap_sha256'=$2`, task.ExplorationID, hash).Scan(&facts); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_artifact_traps WHERE task_id=$1`, task.ID).Scan(&traps); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil || got.Paused || facts != 0 || traps != 0 {
		t.Fatalf("partial trap persisted: facts=%d traps=%d task=%+v err=%v", facts, traps, got, err)
	}
}

func TestArtifactTrapConcurrentInitialPause(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("concurrent trap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)
	hash := strings.Repeat("d", 64)
	var inserted atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, fresh, err := d.Exploration(task.ExplorationID).AddArtifactTrapFact(map[string]any{"summary": "concurrent trap", "trap_sha256": hash}, "worker", nil)
			if err != nil {
				t.Error(err)
				return
			}
			if fresh {
				inserted.Add(1)
			}
		})
	}
	wg.Wait()
	if inserted.Load() != 1 {
		t.Fatalf("initial pauses=%d, want 1", inserted.Load())
	}
	got, err := d.GetTask(task.ID)
	if err != nil || got == nil || !got.Paused {
		t.Fatalf("missing pause: %+v %v", got, err)
	}
}
