package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

const (
	sandboxWatchInterval      = 20 * time.Second
	sandboxWatchHealthTimeout = 5 * time.Second
	// Anti-churn: when the runner flaps, resuming/restarting the task loops on
	// every 20s tick would hammer them. After this many watchdog resumes inside
	// the window, further resumes wait until the window drains.
	sandboxWatchChurnLimit  = 3
	sandboxWatchChurnWindow = 10 * time.Minute
)

// PauseSandboxUnavailable pauses a task because the runner is unavailable
// (ARTEX_SANDBOX=required, no local fallback) and records that it is a
// SANDBOX auto-pause, so startSandboxWatch can restart it once the runner
// reports healthy again. Operator pauses stay plain pauses and are never
// auto-resumed.
func (e *Engine) PauseSandboxUnavailable(taskID string, cause error) {
	e.Pause(taskID, cause)
	var t *Task
	if e.m != nil {
		t, _ = e.m.Task(taskID)
	}
	// Run also starts persisted-paused tasks (startup restore, opening one in
	// the UI): that operator pause must not become watch-resumable.
	if t != nil && t.lifecycleSnapshot().Paused {
		return
	}
	e.markSandboxAutoPaused(taskID)
	if t != nil && t.Store != nil {
		_, _ = t.Store.AppendActivity(db.Activity{
			Kind:    "system",
			IsError: true,
			Summary: "sandbox runner unavailable (ARTEX_SANDBOX=required): task auto-paused, no local fallback; will auto-resume when the runner recovers",
		})
	}
}

// markSandboxAutoPaused records that taskID is paused only because the sandbox
// runner was unavailable. Re-marking refreshes the timestamp; the map is
// owned by sandboxAutoPausedMu.
func (e *Engine) markSandboxAutoPaused(taskID string) {
	e.sandboxAutoPausedMu.Lock()
	if e.sandboxAutoPaused == nil {
		e.sandboxAutoPaused = make(map[string]time.Time)
	}
	e.sandboxAutoPaused[taskID] = time.Now()
	e.sandboxAutoPausedMu.Unlock()
}

func (e *Engine) clearSandboxAutoPaused(taskID string) {
	e.sandboxAutoPausedMu.Lock()
	delete(e.sandboxAutoPaused, taskID)
	e.sandboxAutoPausedMu.Unlock()
}

// sandboxAutoPausedTasks returns a snapshot of the currently marked tasks.
func (e *Engine) sandboxAutoPausedTasks() map[string]time.Time {
	e.sandboxAutoPausedMu.Lock()
	defer e.sandboxAutoPausedMu.Unlock()
	out := make(map[string]time.Time, len(e.sandboxAutoPaused))
	for id, at := range e.sandboxAutoPaused {
		out[id] = at
	}
	return out
}

// runSandboxWatch polls the runner while it holds tasks it auto-paused for
// being unavailable, and resumes those tasks once the runner is healthy again.
// Without it, a task paused mid-runner-restart (host reboot, docker restart)
// stays paused forever with no live loop — the "flag desync" (API shows
// status=paused while nothing runs and no one remembers to resume).
func (s *Server) runSandboxWatch(ctx context.Context) {
	ticker := time.NewTicker(sandboxWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sandboxWatchTick(ctx)
		}
	}
}

func (s *Server) sandboxWatchTick(ctx context.Context) {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	marked := s.engine.sandboxAutoPausedTasks()
	if len(marked) == 0 {
		return
	}
	hctx, cancel := context.WithTimeout(ctx, sandboxWatchHealthTimeout)
	h, err := s.sandboxClient.Health(hctx)
	cancel()
	if err != nil || !h.OK || !h.Docker {
		return // runner still down: keep every mark, probe again next tick
	}
	now := time.Now()
	for taskID := range marked {
		t, ok := s.m.Task(taskID)
		if !ok || s.engine.IsDeleting(taskID) {
			s.engine.clearSandboxAutoPaused(taskID)
			continue
		}
		lifecycle := t.lifecycleSnapshot()
		switch {
		case isTerminalStatus(lifecycle.Status):
			s.engine.clearSandboxAutoPaused(taskID)
		case lifecycle.Queued:
			// The admission queue owns it: FIFO promotion starts it within the
			// concurrency limit (a later stale mark clears once it runs).
		// A persisted pause that is still marked is the runner-outage pause
		// (operator/orchestrator pauses clear the mark): admission lifts it
		// and credits the paused time back onto the deadline.
		// Not paused but never started is not stale: an admission ran Run
		// during the outage and then lifted the pause; the loops need a start.
		case !s.engine.IsPaused(taskID) && s.engine.Started(taskID):
			s.engine.clearSandboxAutoPaused(taskID) // stale mark: task already running
		case s.sandboxWatchChurnBlocked(taskID, now):
			// Runner flapping: hold off until the churn window drains.
		default:
			queued, err := s.sandboxWatchAdmit(t)
			if err != nil {
				log.Printf("[sandbox] runner recovered: task %s not resumed: %v", taskID, err)
				continue
			}
			if !queued && !s.engine.Started(taskID) {
				continue // health regressed mid-resume: Run re-marked the task
			}
			s.recordSandboxAutoResume(taskID, now)
			s.engine.clearSandboxAutoPaused(taskID)
			log.Printf("[sandbox] runner recovered: auto-resumed task %s", taskID)
			if t.Store != nil {
				_, _ = t.Store.AppendActivity(db.Activity{
					Kind:    "system",
					Summary: "sandbox runner recovered: task auto-resumed by the sandbox watchdog",
				})
			}
		}
	}
}

// sandboxWatchAdmit resumes a task the runner outage paused through the normal
// admission path (FIFO queue, concurrency limit, paused-time credit, s.ctx).
// The task state is re-read under concMu, which every pause and admission
// holds: a pause or queueing that lands after the tick read the task wins.
func (s *Server) sandboxWatchAdmit(t *Task) (queued bool, err error) {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	if _, marked := s.engine.sandboxAutoPausedTasks()[t.ID]; !marked || t.lifecycleSnapshot().Queued {
		return false, errors.New("paused by an operator, queued or resumed meanwhile")
	}
	return s.admitTaskLocked(t, "resume", false, true)
}

// recordSandboxAutoResume appends a watchdog-resume stamp for the task,
// pruning entries older than the churn window (keeps the slice bounded).
func (s *Server) recordSandboxAutoResume(taskID string, at time.Time) {
	s.sandboxRecMu.Lock()
	defer s.sandboxRecMu.Unlock()
	if s.sandboxRecResumes == nil {
		s.sandboxRecResumes = make(map[string][]time.Time)
	}
	keep := s.sandboxRecResumes[taskID][:0]
	for _, ts := range s.sandboxRecResumes[taskID] {
		if at.Sub(ts) <= sandboxWatchChurnWindow {
			keep = append(keep, ts)
		}
	}
	s.sandboxRecResumes[taskID] = append(keep, at)
}

// sandboxWatchChurnBlocked reports whether the task hit the resume-storm limit
// inside the churn window.
func (s *Server) sandboxWatchChurnBlocked(taskID string, now time.Time) bool {
	s.sandboxRecMu.Lock()
	defer s.sandboxRecMu.Unlock()
	recent := 0
	for _, ts := range s.sandboxRecResumes[taskID] {
		if now.Sub(ts) <= sandboxWatchChurnWindow {
			recent++
		}
	}
	return recent >= sandboxWatchChurnLimit
}
