package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// notePlanningHeld surfaces a task the planner has parked on needs_attention.
// The round gate returns silently otherwise, so a "running" task can idle
// indefinitely with nothing in the transcript. One announcement per stuck
// fingerprint: a resume or a changed graph re-announces.
func (e *Engine) notePlanningHeld(ctx context.Context, t *Task) {
	gen := t.planResets.Load()
	p, err := t.Store.PlanningProgress(ctx)
	if err != nil {
		return
	}
	if p.State != "needs_attention" {
		// Planning resumed or recovered: forget the announcement so a later
		// hold with the same fingerprint is announced again.
		e.attention.Delete(t.ID)
		return
	}
	// A held wake bypasses the planner outbox flush: replay queued activity
	// (e.g. an announcement whose append failed) even when the announcement
	// itself is deduplicated below.
	e.flushActivityOutbox(t)
	key := fmt.Sprintf("%d:%s", gen, p.Fingerprint)
	if prev, ok := e.attention.Load(t.ID); ok && prev == key {
		return
	}
	msg := planningHeldMessage(p.Reason, p.Failures, p.NextCheck)
	log.Printf("[planner] task %s %s", t.ID, msg)
	if _, persisted := e.emitActivityPersisted(t, db.Activity{Worker: "system", Kind: "text", Summary: msg}); persisted && t.planResets.Load() == gen {
		e.attention.Store(t.ID, key)
	}
}

// planningHeldMessage explains a needs_attention hold in operator terms.
func planningHeldMessage(reason string, failures int, next *time.Time) string {
	msg := fmt.Sprintf("planner needs attention: %d consecutive planning round(s) made no progress on unchanged input", failures)
	if r := strings.TrimSpace(reason); r != "" {
		msg += " (" + r + ")"
	}
	msg += "; waiting for operator input or a graph change"
	if next != nil {
		msg += ", next automatic check at " + next.UTC().Format(time.RFC3339)
	}
	return msg + "."
}
