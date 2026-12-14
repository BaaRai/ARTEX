// F9 assessment wiring (onda 5.3): attach the operator-provided task
// assessment to the planner bundle and keep the human-readable TAREFA.md brief
// beside the task run dir. Mode mirror of wireTaskLessons: read per bundle
// build from the DB, so flipping ARTEX_ASSESSMENT takes effect on the next
// bundle (a running task keeps the bundle it was built with — documented here
// because the lessons flag behaves the same way).
package server

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// assessmentMode reports the ARTEX_ASSESSMENT kill switch: "off" disables
// injection; any other value (including unset) injects.
func assessmentMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ASSESSMENT"))) {
	case "off":
		return "off"
	default:
		return "inject"
	}
}

// wireTaskAssessment selects the F9 guidance visible to a task and, when
// inject mode is on and guidance exists, attaches the rendered Brief() to the
// planner and writes TAREFA.md (0600 — the brief may quote credential notes)
// into the planner's own run directory. Best-effort like every other wire step:
// a storage failure never blocks the bundle.
func (s *Server) wireTaskAssessment(t *Task, pl *agent.Planner) {
	pg := s.m.PG()
	if assessmentMode() == "off" || t == nil || pl == nil || pg == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	a, found, err := pg.GetTaskAssessment(context.Background(), taskID)
	if err != nil {
		log.Printf("[assessment] guidance read failed for task %s: %v", t.ID, err)
		return
	}
	if !found || a == nil {
		return
	}
	brief := a.Brief()
	if brief == "" {
		return
	}
	pl.SetAssessmentBlock(brief)
	writeTaskBrief(pl, taskID, t, brief)
}

// taskBriefTitle resolves the TAREFA.md heading name: the task name, falling
// back to its description, then to a bare id reference.
func taskBriefTitle(t *Task) string {
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	if d := strings.TrimSpace(t.Description); d != "" {
		return d
	}
	return "task #" + t.ID
}

// writeTaskBrief renders and stores TAREFA.md deterministically: header with
// the resolved task name, the goal (when any), then the pinned Brief(). It is
// rewritten ONLY when the desired bytes differ from what is on disk, so
// repeated bundle builds leave an unchanged file (and its mtime) untouched.
// Known limitation: an operator hand-edit that differs from the DB-derived
// content is overwritten on the next bundle build whenever the guidance
// changes.
func writeTaskBrief(pl *agent.Planner, taskID int64, t *Task, brief string) {
	dir := pl.RunDir(taskID)
	if dir == "" {
		return
	}
	var b strings.Builder
	b.WriteString("# TAREFA — " + taskBriefTitle(t) + "\n")
	if g := strings.TrimSpace(t.Goal); g != "" {
		b.WriteString("\n**Goal:** " + g + "\n")
	}
	b.WriteString("\n" + brief)
	content := b.String()

	path := filepath.Join(dir, "TAREFA.md")
	if cur, err := os.ReadFile(path); err == nil && string(cur) == content {
		return // unchanged: preserve bytes and mtime
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[assessment] mkdir %s: %v", dir, err)
		return
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		log.Printf("[assessment] TAREFA.md write failed (%s): %v", path, err)
		return
	}
	// Keep perms exact even when the file pre-existed with looser bits.
	_ = os.Chmod(path, 0o600)
}
