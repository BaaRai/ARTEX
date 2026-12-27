package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestWireTaskLessonsLogsFullSelection proves wireTaskLessons records usage for
// the FULL injectable selection, including lessons trimmed from the rendered
// prose block for length. A trimmed lesson still steers the planner through the
// structured signal (SetLessonSignal, built from the full selection), so it must
// appear in rsi_lesson_usage or the outcome loop (LessonOutcomeScores →
// OrderLessonsByOutcome) can never score or retire it. Before the fix only the
// rendered subset was logged, so a signal-only lesson could influence a task yet
// never be measured.
func TestWireTaskLessonsLogsFullSelection(t *testing.T) {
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
	ctx := context.Background()
	stamp := time.Now().UnixNano()

	task, err := pg.CreateTask(fmt.Sprintf("wire-usage-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	// Six injectable lessons, distinct cues (so the per-cue diversity cap keeps
	// all six) and long actions (so the 1800-char block cannot hold all six).
	// Each rests on its own confirmed finding at evidence_version 0, satisfying
	// both the freshness and dream-provenance injection gates; company/category
	// NULL so the unscoped task sees them.
	const n = 6
	longAction := strings.Repeat("x", 320)
	var lessonIDs []int64
	for i := 0; i < n; i++ {
		var findingID int64
		if err := pg.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
			VALUES ($1,$2,'n','s','high','confirmed') RETURNING id`,
			task.ID, fmt.Sprintf("vc-%d-%d", stamp, i)).Scan(&findingID); err != nil {
			t.Fatalf("insert finding %d: %v", i, err)
		}
		var lessonID int64
		if err := pg.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
			VALUES ($1,'caution',$2,$3,NULL,NULL) RETURNING id`,
			fmt.Sprintf("wire-k-%d-%d", stamp, i), fmt.Sprintf("cue-%d-%d", stamp, i), longAction).Scan(&lessonID); err != nil {
			t.Fatalf("insert lesson %d: %v", i, err)
		}
		if _, err := pg.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
			VALUES ($1,'finding',$2,'',0)`, lessonID, findingID); err != nil {
			t.Fatalf("insert evidence %d: %v", i, err)
		}
		lessonIDs = append(lessonIDs, lessonID)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM rsi_lesson_usage WHERE task_id=$1`, task.ID)
		for _, id := range lessonIDs {
			_, _ = pg.Exec(`DELETE FROM rsi_lesson_evidence WHERE lesson_id=$1`, id)
			_, _ = pg.Exec(`DELETE FROM rsi_lessons WHERE id=$1`, id)
		}
		_ = pg.DeleteTask(task.ID)
	})

	// Sanity: the selection really is all six, and the rendered block really does
	// trim at least one — otherwise the test would not exercise the bug.
	sel, err := pg.TaskLessonsForInjection(ctx, task.ID, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != n {
		t.Fatalf("injectable selection = %d, want %d (gate/scope setup wrong)", len(sel), n)
	}
	_, rendered := db.RenderLessons(sel, 1800)
	if len(rendered) >= n {
		t.Fatalf("rendered %d of %d lessons; test needs the block to trim at least one", len(rendered), n)
	}

	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	wk := agent.NewWorker(nil, "fixture-worker", t.TempDir(), nil, 100000, 4)
	pl := agent.NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 4)
	s.wireTaskLessons(&Task{ID: fmt.Sprint(task.ID)}, wk, pl)

	logged := map[int64]bool{}
	rows, err := pg.Query(`SELECT lesson_id FROM rsi_lesson_usage WHERE task_id=$1 AND mode='inject'`, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		logged[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}

	// Every selected lesson — rendered or signal-only — must be logged.
	if len(logged) != n {
		t.Fatalf("rsi_lesson_usage rows = %d, want %d (full selection)", len(logged), n)
	}
	for _, id := range lessonIDs {
		if !logged[id] {
			t.Fatalf("selected lesson %d not logged in rsi_lesson_usage", id)
		}
	}

	// Explicit twin: a rendered lesson is logged (positive), AND at least one
	// trimmed, signal-only lesson is logged (the case the bug dropped).
	renderedSet := map[int64]bool{}
	for _, id := range rendered {
		renderedSet[id] = true
		if !logged[id] {
			t.Fatalf("rendered lesson %d not logged", id)
		}
	}
	trimmedLogged := 0
	for _, id := range lessonIDs {
		if !renderedSet[id] && logged[id] {
			trimmedLogged++
		}
	}
	if trimmedLogged == 0 {
		t.Fatalf("no signal-only (trimmed) lesson was logged; fix not exercised")
	}
}
