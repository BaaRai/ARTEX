package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// Task progress pushes (ntfy only).
//
// The notification outbox is built around findings: every event row, filter
// and renderer is keyed on a finding. Task lifecycle is a different thing — a
// best-effort "what is my scan doing" ping — so it skips the outbox and goes
// straight to every enabled ntfy channel whose task_progress level asks for
// it. A failed ping is logged and dropped; findings keep their own retrying
// path.
//
//	milestones: task running (first planner round / intent in this process),
//	            task finished (done / failed / timeout, with a findings tally)
//	verbose:    milestones + one ping per finished worker intent

// taskProgressTimeout bounds one fan-out (channel listing plus every send).
const taskProgressTimeout = 30 * time.Second

// taskProgress is the per-process state of task progress pushes. The zero value
// is ready to use.
type taskProgress struct {
	// announced holds the ids of tasks whose "running" ping was sent in this
	// process. Cleared on a terminal status so a revive announces again.
	announced sync.Map
	// finished holds the terminal status last pushed per task id, so a repeated
	// notifyTerminal for the same end sends nothing. Cleared when the task runs
	// again.
	finished sync.Map
}

// onTaskActivity is called for every activity record a task emits.
func (m *Manager) onTaskActivity(t *Task, r db.Activity) {
	if m == nil || m.pg == nil || t == nil {
		return
	}
	intentResult := r.Kind == "result" && r.NodeID != nil && r.Worker != "mainagent"
	if r.Kind == "round" || intentResult {
		if _, seen := m.progress.announced.LoadOrStore(t.ID, struct{}{}); !seen {
			m.progress.finished.Delete(t.ID)
			name := taskDisplayName(t.ID, t.lifecycleSnapshot().Name)
			goal := t.Goal
			m.pushTaskProgress(notify.NtfyProgressMilestones, func(base string) notify.ProgressEvent {
				return notify.ProgressEvent{
					Title:    name + " is running",
					Body:     strings.TrimSpace("Goal: " + notify.OneLine(goal, 300)),
					Click:    taskDetailURL(base, t.ID),
					Priority: 2,
					Tags:     []string{"rocket"},
				}
			})
		}
	}
	if !intentResult {
		return
	}
	name := taskDisplayName(t.ID, t.lifecycleSnapshot().Name)
	worker, summary, failed := r.Worker, r.Summary, r.IsError
	nodeID := *r.NodeID
	m.pushTaskProgress(notify.NtfyProgressVerbose, func(base string) notify.ProgressEvent {
		verb, tag := "finished", "white_check_mark"
		if failed {
			verb, tag = "failed", "x"
		}
		return notify.ProgressEvent{
			Title:    fmt.Sprintf("%s · intent #%d %s", name, nodeID, verb),
			Body:     strings.TrimSpace(worker + ": " + notify.OneLine(summary, 400)),
			Click:    taskDetailURL(base, t.ID),
			Priority: 2,
			Tags:     []string{tag},
		}
	})
}

// onTaskTerminal is called from notifyTerminal, the one place every path that
// ends a task (SetTaskStatus, SetTaskStatusGuarded, CompleteTaskIfGoalsSettled,
// SettleTaskTerminal) goes through. It can run more than once for the same end
// (SetTaskStatus is called again on an already finished task), so the status
// pushed last is remembered and a repeat is skipped.
func (m *Manager) onTaskTerminal(id string) {
	if m == nil || m.pg == nil {
		return
	}
	m.progress.announced.Delete(id)
	m.mu.RLock()
	var snap taskLifecycleState
	t := m.tasks[id]
	if t != nil {
		snap = t.lifecycleSnapshot()
	}
	m.mu.RUnlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return
	}
	status := snap.Status
	if status == "" {
		if row, err := m.pg.GetTask(n); err == nil && row != nil {
			status = row.Status
		}
	}
	if !db.IsTerminal(status) {
		return
	}
	if prev, ok := m.progress.finished.Load(id); ok && prev == status {
		return
	}
	m.progress.finished.Store(id, status)
	name := taskDisplayName(id, snap.Name)
	started := snap.FirstRunAt
	if started == 0 && t != nil {
		started = t.CreatedAt
	}
	m.pushTaskProgress(notify.NtfyProgressMilestones, func(base string) notify.ProgressEvent {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		endReason, _ := m.pg.TaskEndReason(ctx, n)
		// Titles carry no emoji: the ntfy tag (white_check_mark, ...) already
		// renders one in front of the title, and a second would just repeat it.
		var title, tag string
		prio := 3
		switch status {
		case "done":
			title, tag = name+" completed", "white_check_mark"
		case "timeout":
			title, tag, prio = name+" timed out", "hourglass", 4
			if endReason == db.EndReasonBudget {
				title = name + " stopped: run budget exhausted"
			}
		default:
			title, tag, prio = name+" "+status, "x", 4
		}
		var lines []string
		if started > 0 {
			lines = append(lines, "Duration: "+time.Since(time.Unix(started, 0)).Round(time.Minute).String())
		}
		if counts, err := m.pg.FindingSeverityCountsForTask(ctx, n); err == nil {
			lines = append(lines, "Findings: "+findingTally(counts))
			if counts["critical"] > 0 || counts["high"] > 0 {
				prio = 4
			}
		}
		return notify.ProgressEvent{
			Title:    title,
			Body:     strings.Join(lines, "\n"),
			Click:    taskDetailURL(base, id),
			Priority: prio,
			Tags:     []string{tag},
		}
	})
}

// pushTaskProgress sends one event, built lazily, to every enabled ntfy channel
// whose task_progress level reaches minLevel. Runs in the background: callers
// sit on lifecycle paths that must never wait on a phone push.
func (m *Manager) pushTaskProgress(minLevel string, build func(baseURL string) notify.ProgressEvent) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), taskProgressTimeout)
		defer cancel()
		if !m.pg.GetBool(settingNotifyEnabled, true) {
			return
		}
		channels, err := m.pg.ListNotificationChannels(ctx)
		if err != nil {
			log.Printf("[notify] task progress: listing channels failed: %v", err)
			return
		}
		var ev *notify.ProgressEvent
		for _, ch := range channels {
			if ch.Kind != notify.KindNtfy || !ch.IsEnabled() {
				continue
			}
			var cfg map[string]any
			_ = json.Unmarshal(ch.Config, &cfg)
			if !progressLevelReaches(notify.NtfyProgressLevel(cfg), minLevel) {
				continue
			}
			if ev == nil {
				e := build(m.notifyPublicBaseURL())
				ev = &e
			}
			if err := notify.SendNtfyProgress(ctx, cfg, *ev); err != nil {
				log.Printf("[notify] task progress to channel %d (%s) failed: %v", ch.ID, ch.Name, err)
			}
		}
	}()
}

// progressLevelReaches reports whether a channel at level have wants events
// of level want.
func progressLevelReaches(have, want string) bool {
	rank := func(l string) int {
		switch l {
		case notify.NtfyProgressMilestones:
			return 1
		case notify.NtfyProgressVerbose:
			return 2
		default:
			return 0
		}
	}
	return rank(have) > 0 && rank(have) >= rank(want)
}

func (m *Manager) notifyPublicBaseURL() string {
	v, ok, err := m.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

func taskDetailURL(base, id string) string {
	if base == "" {
		return ""
	}
	return base + "/function/tasks/detail?id=" + id
}

func taskDisplayName(id, name string) string {
	if name = strings.TrimSpace(name); name != "" {
		return notify.OneLine(name, 60)
	}
	return "Task #" + id
}

// findingTally renders severity counts as "2 high, 1 medium" (or "none").
func findingTally(counts map[string]int) string {
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	other := 0
	for sev, n := range counts {
		switch sev {
		case "critical", "high", "medium", "low":
		default:
			other += n
		}
	}
	if other > 0 {
		parts = append(parts, fmt.Sprintf("%d other", other))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}
