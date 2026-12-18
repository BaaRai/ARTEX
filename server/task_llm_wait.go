package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Subscription waits (claude-oauth). A Claude subscription that is used up,
// close to its limit or running on paid extra usage refuses every call with an
// agent.ClaudeQuotaError (see agent/claude_bridge_quota.go). Its work must not
// move to another profile, so the task checkpoints instead, on the machinery an
// exhausted profile chain already uses:
//
//   - the task records a wait until the window resets (task_llm_waits, so it
//     survives a restart) and its planner and workers idle: the engine's
//     resolver returns no agents while the wait lasts;
//   - a worker whose call was refused settles its intent as blocked with
//     db.IntentBlockedLLMQuota; its transcript ends at the last completed turn;
//   - the planner's refused round is not counted as a planning failure, a
//     refused goal decomposition does not fail the task, and the timeout
//     budget does not run while the task waits (credited back, like a pause);
//   - once the wait has passed (the scheduler checks every tick) or the
//     operator saves the task's LLM settings, the wait ends: quota-blocked
//     intents reopen and resume from their transcripts, the planner is woken,
//     and a deferred goal decomposition runs.

// llmWait returns the task's subscription wait; a zero time means none.
func (t *Task) llmWait() (time.Time, string) {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return t.llmWaitUntil, t.llmWaitReason
}

func (t *Task) llmWaitCredential() string {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return t.llmWaitCred
}

func (t *Task) llmWaiting() bool {
	until, _ := t.llmWait()
	return !until.IsZero()
}

func (t *Task) setLLMWait(until time.Time, reason, credential string) {
	t.llmMu.Lock()
	t.llmWaitUntil, t.llmWaitReason, t.llmWaitCred = until, reason, credential
	t.llmMu.Unlock()
}

func timeRFCOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// recordTaskLLMWait parks a task after one of its model calls was refused
// because the Claude subscription is held. The first refusal announces the
// wait; later ones (other workers finding out) only move its end.
func (s *Server) recordTaskLLMWait(taskID string, t *Task, profileID int64, quota *agent.ClaudeQuotaError) {
	if t == nil {
		if t, _ = s.m.Task(taskID); t == nil {
			return
		}
	}
	reason := quota.Error()
	first := !t.llmWaiting()
	if s.m != nil && s.m.pg != nil {
		if n, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			inserted, err := s.m.pg.SetTaskLLMWait(n, quota.Until, reason, quota.Credential)
			if err != nil {
				// The in-memory wait still parks the task now; a restart before
				// the window resets would probe it once and park it again.
				log.Printf("[llm-wait] task %s: persist wait: %v", t.ID, err)
			} else {
				first = inserted
			}
		}
	}
	t.setLLMWait(quota.Until, reason, quota.Credential)
	if !first {
		return
	}
	summary := fmt.Sprintf("Claude subscription %s: the task waits and resumes on its own at %s. No other LLM profile is used.",
		claudeQuotaPhrase(quota), quota.Until.UTC().Format(time.RFC3339))
	var profile *llmAuditProfile
	if profileID > 0 {
		profile = s.llmAuditProfile(profileID)
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{Mode: "waiting", Reason: reason, Previous: profile}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_failover", Summary: summary, Detail: reason, Metadata: metadata})
	log.Printf("[llm-wait] task %s: %s", t.ID, summary)
}

func claudeQuotaPhrase(q *agent.ClaudeQuotaError) string {
	switch q.Reason {
	case agent.ClaudeQuotaNearLimit:
		return fmt.Sprintf("is at %.0f%% of its %s window (stop threshold %.0f%%)", q.Used*100, orDefault(q.LimitType, "current"), q.Stop*100)
	case agent.ClaudeQuotaExtraUsage:
		return "was being served from paid extra usage"
	}
	if q.LimitType != "" {
		return "usage limit reached (" + q.LimitType + " window)"
	}
	return "usage limit reached"
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// endTaskLLMWait ends a task's subscription wait and puts its stopped work
// back: quota-blocked intents reopen, the planner is woken, and a task whose
// goal decomposition was deferred is started. manual is the operator resuming
// before the reset: it also lifts the bridge's own hold, so the next call
// probes the subscription (a window that is still used up refuses it and the
// task waits again). It reports whether the task was waiting.
func (s *Server) endTaskLLMWait(t *Task, why string, manual bool) bool {
	until, _ := t.llmWait()
	had := !until.IsZero()
	credential := t.llmWaitCredential()
	if s.m != nil && s.m.pg != nil {
		if n, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			cleared, stored, deadline, err := s.m.pg.ClearTaskLLMWait(n)
			if err != nil {
				log.Printf("[llm-wait] task %s: clear wait: %v", t.ID, err)
				return false // retried on the next scheduler tick
			}
			had = had || cleared
			if credential == "" {
				credential = stored
			}
			if deadline != nil {
				// The wait was credited onto the timeout budget, as a pause is.
				t.updateLifecycle(func(state *taskLifecycleState) { state.DeadlineAt = deadline.Unix() })
				s.engine.refreshTaskDeadline(t)
			}
		}
	}
	if !had {
		// Saving the LLM settings of a task that is not waiting must not lift
		// the hold other tasks are waiting on (or let calls run on extra usage).
		return false
	}
	if manual {
		agent.ReleaseClaudeSubscription(credential)
	}
	t.setLLMWait(time.Time{}, "", "")
	lifecycle := t.lifecycleSnapshot()
	var reopened int64
	if !isTerminalStatus(lifecycle.Status) && t.Store != nil {
		n, err := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota)
		if err != nil {
			log.Printf("[llm-wait] task %s: reopen quota-blocked intents: %v", t.ID, err)
		}
		reopened = n
	}
	summary := fmt.Sprintf("Claude subscription wait over (%s): %d blocked intents reopened, work resumes", why, reopened)
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{Mode: "resumed", Reason: why}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
	log.Printf("[llm-wait] task %s: %s", t.ID, summary)
	// A task refused before its first planning round (goal decomposition
	// deferred) never started its engine. A queued one is admitted by the
	// concurrency reconciler now that it is ready again.
	if !isTerminalStatus(lifecycle.Status) && !lifecycle.Queued && !lifecycle.Paused && !s.engine.Started(t.ID) {
		if _, err := s.admitTask(t, s.resumeAdmissionMode(t)); err != nil {
			log.Printf("[llm-wait] task %s: restart after the wait: %v", t.ID, err)
		}
	}
	t.Notify()
	return true
}

// resumeDueLLMWaits ends every subscription wait whose time has come. The
// scheduler calls it on each tick, ahead of the concurrency reconciler.
func (s *Server) resumeDueLLMWaits(now time.Time) {
	for _, t := range s.m.List() {
		if until, _ := t.llmWait(); !until.IsZero() && !now.Before(until) {
			s.endTaskLLMWait(t, "the subscription window reset", false)
		}
	}
}

// restoreTaskLLMWaits reloads persisted waits after a restart, before any task
// loop runs, and holds each login until the latest of its waits so the first
// call after startup does not probe a window known to be used up.
func (s *Server) restoreTaskLLMWaits() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	waits, err := s.m.pg.TaskLLMWaits()
	if err != nil {
		log.Printf("[llm-wait] restore waits: %v", err)
		return
	}
	latest := map[string]time.Time{}
	for _, w := range waits {
		t, ok := s.m.Task(strconv.FormatInt(w.TaskID, 10))
		if !ok {
			continue
		}
		t.setLLMWait(w.Until, w.Reason, w.Credential)
		if w.Until.After(latest[w.Credential]) {
			latest[w.Credential] = w.Until
		}
		log.Printf("[llm-wait] task %s waits for the Claude subscription until %s", t.ID, w.Until.UTC().Format(time.RFC3339))
	}
	for credential, until := range latest {
		agent.HoldClaudeSubscription(credential, until, "")
	}
}

// deferredBootstrap reports a waiting task that has no goals yet: its goal
// decomposition was refused. Its loops must not start before the wait ends,
// or the planner's goalless branch would settle it as done.
func (s *Server) deferredBootstrap(t *Task) bool {
	return t.llmWaiting() && s.resumeAdmissionMode(t) == "bootstrap"
}
