package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestWireTaskLessonsPoolBeatsSupportTruncation is #10: the candidate pool must
// be fetched deeper than the final injection count, so cue diversification (and
// outcome ranking) choose from more than the support/id-ordered top slice.
//
// Setup: eight lessons sharing ONE cue occupy the highest ids (so the DB order
// returns them first), and five further lessons with DISTINCT cues sit just
// behind them. With a shallow fetch of the inject count the pool is the eight
// same-cue rows, which the per-cue diversity cap collapses to a single injected
// lesson — the five distinct cues never enter the pool. A deep pool fetches all
// thirteen, so diversification keeps one per cue: six lessons injected.
func TestWireTaskLessonsPoolBeatsSupportTruncation(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	t.Setenv("ARTEX_RSI_LESSONS", "inject")
	t.Setenv("ARTEX_RSI_LESSONS_HOLDOUT", "0")
	t.Setenv("ARTEX_RSI_LESSONS_PER_CUE", "1")
	ctx := context.Background()
	stamp := time.Now().UnixNano()

	task, err := pg.CreateTask(fmt.Sprintf("wire-pool-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	var lessonIDs []int64
	// mk inserts one injectable caution lesson with the given cue, grounded on a
	// fresh confirmed finding (satisfies both injection gates; company/category
	// NULL so the unscoped task sees it).
	mk := func(cue, key string) {
		var findingID int64
		if err := pg.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
			VALUES ($1,$2,'n','s','high','confirmed') RETURNING id`, task.ID, cue).Scan(&findingID); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
		var lessonID int64
		if err := pg.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
			VALUES ($1,'caution',$2,$3,NULL,NULL) RETURNING id`, key, cue, "act "+key).Scan(&lessonID); err != nil {
			t.Fatalf("insert lesson: %v", err)
		}
		if _, err := pg.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
			VALUES ($1,'finding',$2,'',0)`, lessonID, findingID); err != nil {
			t.Fatalf("insert evidence: %v", err)
		}
		lessonIDs = append(lessonIDs, lessonID)
	}

	// Distinct-cue lessons first (lower ids), then the eight same-cue lessons
	// (higher ids) so the DB's id-DESC tiebreak returns the same-cue block first.
	const distinct = 5
	sharedCue := fmt.Sprintf("shared-%d", stamp)
	for i := 0; i < distinct; i++ {
		mk(fmt.Sprintf("distinct-%d-%d", stamp, i), fmt.Sprintf("pool-d-%d-%d", stamp, i))
	}
	for i := 0; i < rsiLessonInjectMax; i++ {
		mk(sharedCue, fmt.Sprintf("pool-s-%d-%d", stamp, i))
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM rsi_lesson_usage WHERE task_id=$1`, task.ID)
		for _, id := range lessonIDs {
			_, _ = pg.Exec(`DELETE FROM rsi_lesson_evidence WHERE lesson_id=$1`, id)
			_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, id)
		}
		_ = pg.DeleteTask(task.ID)
	})

	// Sanity: a shallow fetch of the inject count returns only the same-cue block,
	// which the per-cue cap would collapse to one — the defect this guards against.
	shallow, err := pg.TaskLessonsForInjection(ctx, task.ID, rsiLessonInjectMax)
	if err != nil {
		t.Fatal(err)
	}
	if len(shallow) != rsiLessonInjectMax {
		t.Fatalf("shallow fetch = %d, want %d", len(shallow), rsiLessonInjectMax)
	}
	shallowCues := map[string]bool{}
	for _, l := range shallow {
		shallowCues[l.Cue] = true
	}
	if len(shallowCues) != 1 {
		t.Fatalf("shallow fetch spans %d cues, want 1 (setup must put the same-cue block on top)", len(shallowCues))
	}

	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	wk := agent.NewWorker(nil, "fixture-worker", t.TempDir(), nil, 100000, 4)
	pl := agent.NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 4)
	s.wireTaskLessons(&Task{ID: fmt.Sprint(task.ID)}, wk, pl)

	// After the deep pool + per-cue diversification: one shared-cue lesson plus
	// all five distinct cues = six injected/logged. The shallow-pool defect would
	// log only the single surviving shared-cue lesson.
	var logged int
	if err := pg.QueryRow(`SELECT count(*) FROM rsi_lesson_usage WHERE task_id=$1 AND mode='inject'`, task.ID).Scan(&logged); err != nil {
		t.Fatal(err)
	}
	if want := distinct + 1; logged != want {
		t.Fatalf("injected/logged lessons = %d, want %d (deep pool must let diversification reach the distinct cues)", logged, want)
	}

	// The shared cue is represented exactly once (per-cue cap), and every distinct
	// cue made it in.
	var sharedLogged int
	if err := pg.QueryRow(`SELECT count(*) FROM rsi_lesson_usage u JOIN rsi_lessons l ON l.id=u.lesson_id
		WHERE u.task_id=$1 AND u.mode='inject' AND l.cue=$2`, task.ID, sharedCue).Scan(&sharedLogged); err != nil {
		t.Fatal(err)
	}
	if sharedLogged != 1 {
		t.Fatalf("shared cue logged %d times, want 1 (per-cue cap)", sharedLogged)
	}
}
