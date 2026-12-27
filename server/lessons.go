package server

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/rsi/lift"
)

// rsiLessonsMode reads the shadow-mode switch:
//
//	off (default)  no selection, no logging, no prompt change
//	shadow         select lessons and log what would have been shown
//	inject         select, log, and append the block to planner/worker prompts
//
// The flag is read per task-bundle build, so changing it needs a new task or a
// task-agent invalidation, not a restart.
func rsiLessonsMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS"))) {
	case "shadow":
		return "shadow"
	case "inject":
		return "inject"
	default:
		return "off"
	}
}

// rsiHoldoutPerMille reads the lift-experiment holdout rate in parts per
// thousand from ARTEX_RSI_LESSONS_HOLDOUT. It governs only inject mode: the
// given fraction of inject-mode tasks is deterministically held out of
// injection (logged as shadow) so the two arms' outcomes can be compared.
// Unset, empty, non-numeric, or <=0 means 0 (no task held out; inject behaves
// exactly as before). Values are clamped to [0, 1000].
func rsiHoldoutPerMille() int {
	v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS_HOLDOUT")))
	if err != nil || v < 0 {
		return 0
	}
	if v > 1000 {
		return 1000
	}
	return v
}

// rsiLessonsPerCue reads the cue-space diversity cap from
// ARTEX_RSI_LESSONS_PER_CUE: the most lessons per normalized cue allowed into an
// injection selection, so one cue family cannot spend the whole budget. Unset or
// empty means 1 (dedup to one lesson per cue). A value <= 0 disables the dedup
// (every lesson kept); other values are the per-cue cap.
func rsiLessonsPerCue() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS_PER_CUE"))
	if raw == "" {
		return 1
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 1
	}
	return v
}

// wireTaskLessons selects the lessons visible to a task and, in inject mode,
// attaches the rendered block to the planner and worker. The block is
// code-owned: it is appended after the rendered prompt and cannot be removed
// by editing the prompt in the UI. Usage is logged in both modes so a later
// comparison can tell which tasks saw which lessons.
const (
	// rsiLessonInjectMax is how many lessons the final injection selection keeps
	// after outcome ranking and cue diversification.
	rsiLessonInjectMax = 8
	// rsiLessonPoolMax is how deep a candidate pool is fetched BEFORE ranking and
	// diversification. The DB query orders by scope then support, so fetching only
	// the final count would let the support order pre-decide the selection: a
	// high-outcome or distinct-cue lesson sitting past the top rsiLessonInjectMax
	// could never be promoted by OrderLessonsByOutcome or kept by DiversifyLessons.
	// A deeper pool gives both passes room to work; it is one bounded query.
	rsiLessonPoolMax = 64
)

func (s *Server) wireTaskLessons(t *Task, wk *agent.Worker, pl *agent.Planner) {
	mode := rsiLessonsMode()
	if mode == "off" || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	lessons, err := s.m.PG().TaskLessonsForInjection(context.Background(), taskID, rsiLessonPoolMax)
	if err != nil {
		log.Printf("[rsi] lesson selection failed for task %s: %v", t.ID, err)
		return
	}
	// Outcome-weight the selection: rank lessons that led to confirmed findings
	// ahead of ones that did not, and drop measured below-threshold lessons.
	// This is where the usage ledger (rsi_lesson_usage) finally feeds back into
	// which lessons get injected. A read failure leaves the scope ordering intact.
	ids0 := make([]int64, len(lessons))
	for i, l := range lessons {
		ids0[i] = l.ID
	}
	if scores, serr := s.m.PG().LessonOutcomeScores(context.Background(), ids0); serr != nil {
		log.Printf("[rsi] lesson outcome scoring failed for task %s: %v", t.ID, serr)
	} else {
		lessons = db.OrderLessonsByOutcome(lessons, scores, db.LessonOutcomeRetireBelow)
	}
	// Cue-space diversity: cap lessons per cue so the injected block (and the
	// structured signal built from it) spans distinct cue families rather than
	// repeating one. Applied after outcome ranking so the best lesson per cue is
	// the one kept.
	lessons = db.DiversifyLessons(lessons, rsiLessonsPerCue())
	// Trim to the final injection count AFTER ranking and diversification, so the
	// deep candidate pool only widened what the two passes could choose from, not
	// how many lessons are injected/logged.
	if len(lessons) > rsiLessonInjectMax {
		lessons = lessons[:rsiLessonInjectMax]
	}
	if len(lessons) == 0 {
		return
	}
	block, _ := db.RenderLessons(lessons, 1800)
	// Lift experiment: in inject mode, deterministically hold a configured
	// fraction of tasks out of injection — they are logged as shadow instead,
	// so rsi/lift can later compare the injected and held-out arms' outcomes.
	// With ARTEX_RSI_LESSONS_HOLDOUT unset (0) no task is held out and effMode
	// == mode, so behavior is identical to before this experiment existed.
	effMode := mode
	if mode == "inject" && lift.Arm(taskID, rsiHoldoutPerMille()) == lift.ArmHoldout {
		effMode = "shadow"
	}
	if effMode == "inject" {
		if block != "" {
			wk.SetLessonsBlock(block)
			pl.SetLessonsBlock(block)
		}
		// Structured path alongside the prose block (same inject gate): the planner
		// reads the lessons' kind+cue in code to deprioritize candidate intents a
		// prior lesson warns against and boost recommended ones. Built from the full
		// selection, not only the rendered IDs, so a lesson trimmed from the prose
		// block for length still steers intent ranking.
		pl.SetLessonSignal(agent.NewLessonSignal(lessons))
	}
	// Log every selected lesson that influenced the task — the full post-diversify
	// selection, not only the lessons that fit the rendered prose block. The
	// structured signal (SetLessonSignal) steers intent ranking from the FULL
	// selection, so a lesson trimmed from the block for length still affects the
	// task; logging only the rendered subset left those signal-only lessons out of
	// rsi_lesson_usage entirely, so the outcome loop (LessonOutcomeScores →
	// OrderLessonsByOutcome) could never score or retire them. Logging the full
	// selection in both modes also keeps the inject and held-out (shadow) arms'
	// usage sets comparable for the lift experiment, and records usage even when a
	// non-empty selection renders to an empty block.
	usageIDs := make([]int64, len(lessons))
	for i, l := range lessons {
		usageIDs[i] = l.ID
	}
	if err := s.m.PG().LogLessonUsage(context.Background(), taskID, usageIDs, effMode); err != nil {
		log.Printf("[rsi] lesson usage log failed for task %s: %v", t.ID, err)
	}
}

// taskLessons returns the lessons visible to one task plus the rendered block.
// Read-only: it never extracts.
func (s *Server) taskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	lessons, err := s.m.PG().TaskLessons(r.Context(), id, 50)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson list failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson query failed")
		return
	}
	block, _ := db.RenderLessons(lessons, 1800)
	writeJSON(w, 200, map[string]any{
		"mode":    rsiLessonsMode(),
		"lessons": lessons,
		"block":   block,
		"count":   len(lessons),
	})
}

// extractTaskLessons derives candidate lessons from one task's findings and
// retests. It is idempotent; call it after the task closes (the manager does
// this automatically on terminal status) or manually for a backfill.
func (s *Server) extractTaskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	n, err := s.m.PG().ExtractLessonsForTask(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson extraction failed")
		return
	}
	writeJSON(w, 200, map[string]any{"extracted": n})
}
