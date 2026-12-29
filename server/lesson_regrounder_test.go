package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// driftedLesson creates a task, a confirmed finding, a caution lesson grounded
// on that finding, then bumps the finding's evidence_version so the lesson's
// evidence is drifted (present finding, moved version). It returns the finding
// id, the lesson cue, and the bumped version. Cleanup removes all of it.
func driftedLesson(t *testing.T, pg *db.DB, tag string) (findingID int64, cue string, bumped int64) {
	t.Helper()
	stamp := time.Now().UnixNano()
	cue = fmt.Sprintf("rg-%s-%d", tag, stamp)
	bumped = 5
	task, err := pg.CreateTask(fmt.Sprintf("rg-wire-%s-%d", tag, stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'n','s','high','confirmed') RETURNING id`, task.ID, cue).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	var lessonID int64
	if err := pg.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
		VALUES ($1,'caution',$2,'act',NULL,NULL) RETURNING id`,
		fmt.Sprintf("rg-k-%s-%d", tag, stamp), cue).Scan(&lessonID); err != nil {
		t.Fatalf("insert lesson: %v", err)
	}
	if _, err := pg.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
		VALUES ($1,'finding',$2,'',0)`, lessonID, findingID); err != nil {
		t.Fatalf("insert evidence: %v", err)
	}
	// Drift: bump the finding's evidence_version past the grounded 0.
	if _, err := pg.Exec(`UPDATE findings SET evidence_version=$2 WHERE id=$1`, findingID, bumped); err != nil {
		t.Fatalf("bump evidence_version: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM rsi_lesson_evidence WHERE lesson_id=$1`, lessonID)
		_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, lessonID)
		_ = pg.DeleteTask(task.ID)
	})
	return findingID, cue, bumped
}

func groundedVersion(t *testing.T, pg *db.DB, findingID int64) int64 {
	t.Helper()
	var v int64
	if err := pg.QueryRow(`SELECT grounded_evidence_version FROM rsi_lesson_evidence
		WHERE source_kind='finding' AND source_id=$1 AND withdrawn_at IS NULL`, findingID).Scan(&v); err != nil {
		t.Fatalf("read grounded version: %v", err)
	}
	return v
}

// TestSweepLessonRegroundingGatedAndActs proves the background sweep re-grounds
// a drifted lesson when the RSI lessons subsystem is on, and is a no-op when it
// is entirely off (so turning lessons off parks the mutator).
func TestSweepLessonRegroundingGatedAndActs(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	ctx := context.Background()
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}

	// Off: subsystem fully disabled -> sweep must not touch the drifted evidence.
	t.Run("off/no-op", func(t *testing.T) {
		t.Setenv("ARTEX_RSI_LESSONS", "off")
		t.Setenv("ARTEX_RSI_LESSONS_ENABLED", "")
		findingID, _, _ := driftedLesson(t, pg, "off")
		s.sweepLessonRegrounding(ctx)
		if got := groundedVersion(t, pg, findingID); got != 0 {
			t.Fatalf("grounded version after off sweep = %d, want 0 (must be a no-op)", got)
		}
	})

	// On (inject): sweep re-grounds the drifted lesson to the finding's version.
	t.Run("inject/acts", func(t *testing.T) {
		t.Setenv("ARTEX_RSI_LESSONS", "inject")
		t.Setenv("ARTEX_RSI_LESSONS_ENABLED", "")
		findingID, _, bumped := driftedLesson(t, pg, "inject")
		s.sweepLessonRegrounding(ctx)
		if got := groundedVersion(t, pg, findingID); got != bumped {
			t.Fatalf("grounded version after inject sweep = %d, want %d (re-grounded)", got, bumped)
		}
	})
}
