package server

import (
	"strconv"
)

// Stall escalation (validation-vs-sota P0-B): a cheap default model sometimes
// spins on hard subproblems — many tool actions, zero new facts. Once that
// fact-free streak reaches stallEscalateThreshold, every further worker
// dispatch is pinned to the configured escalation profile until a new fact
// lands, which resets the counter. The pin only applies while the profile is
// READY in the task's LLM chain — exactly the per-intent rotation pin rule in
// taskLLMRuntime.currentFor — so it can never select a missing or exhausted
// provider. Best-effort by contract: any lookup failure degrades to "no
// escalation" and the plain dispatch proceeds.

const (
	// stallEscalateSettingKey names the global setting carrying the escalation
	// profile id; unset or unparseable disables the feature.
	stallEscalateSettingKey = "llm_stall_escalate_profile_id"
	// stallEscalateThreshold is the fact-free tool-action streak that arms the
	// escalation. Chosen from the 2026-12-02 SOTA validation (paper OR 8.79):
	// deep on cheap models, generous enough to ride out ordinary recon bursts.
	stallEscalateThreshold = 12
)

// stallEscalatedProfile returns the profile id the task's next worker dispatch
// should run on while stalled, or 0 when escalation does not apply.
func (e *Engine) stallEscalatedProfile(t *Task) int64 {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return 0
	}
	taskNum, err := parseTaskID(t.ID)
	if err != nil {
		return 0
	}
	raw, ok, err := e.m.pg.GetSetting(stallEscalateSettingKey)
	if err != nil || !ok || raw == "" {
		return 0
	}
	escID, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || escID <= 0 {
		return 0
	}
	n, err := e.m.pg.ToolActionsSinceLastFact(taskNum, t.ExpID)
	if err != nil || n < stallEscalateThreshold {
		return 0
	}
	pt, err := e.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return 0
	}
	for _, id := range pt.ReadyLLMProfileIDs {
		if id == escID {
			return escID
		}
	}
	return 0
}
