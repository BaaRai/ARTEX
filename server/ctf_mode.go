package server

import (
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/ratecap"
)

// ctf reports whether the task runs in ctf mode. The mode is fixed at creation.
func (t *Task) ctf() bool { return t != nil && t.TaskMode == db.TaskModeCTF }

// ctfTask is Task.ctf by task id, false for an unknown task.
func (m *Manager) ctfTask(taskID string) bool {
	if m == nil {
		return false
	}
	t, _ := m.Task(taskID)
	return t.ctf()
}

// runCaps resolves a task's enforced egress caps for the recording proxy. An
// unknown task, or one with no cap set, resolves to zero (off) caps, so the
// resolver never turns a cap on for a task that did not ask for one.
func (m *Manager) runCaps(taskID string) (ratecap.RateCap, ratecap.MutationCap) {
	var rc ratecap.RateCap
	var mc ratecap.MutationCap
	if m == nil {
		return rc, mc
	}
	t, ok := m.Task(taskID)
	if !ok || t == nil {
		return rc, mc
	}
	if t.RateCap != nil {
		rc = *t.RateCap
	}
	if t.MutationCap != nil {
		mc = *t.MutationCap
	}
	return rc, mc
}
