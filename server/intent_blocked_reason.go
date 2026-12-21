package server

import (
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// pauseRollsBackIntent reports whether a pause-cancelled run should return its
// intent to the frontier. A run that finished with no error keeps its result
// even when the pause arrives in the settle window.
func pauseRollsBackIntent(paused bool, err error) bool { return paused && err != nil }

// intentTerminalState decides how a finished worker run is recorded. A run that
// persisted nothing (no fact, finding or asset) is not "covered": it is
// exhausted, so the planner inspects the trace instead of skipping the
// direction forever, unless it delivered a chat message. max_turns and
// timeouts are never completion, and an error is blocked whatever it wrote.
func intentTerminalState(err error, reason harness.TerminalReason, wrote agent.WriteCounts, hasChatMessage bool) string {
	switch {
	case err != nil:
		return "blocked"
	case reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout:
		return "exhausted"
	case wrote.Total() == 0 && !hasChatMessage:
		return "exhausted"
	}
	return "done"
}

// blockedReasonFromError returns a short, sanitized reason for a blocked run so
// the planner, the wait validator and the UI see why instead of an anonymous
// block. Egress refusals get a stable code that an operator scope approval
// reopens.
func blockedReasonFromError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	for _, sig := range []string{"not in task scope", "egress denied"} {
		if strings.Contains(msg, sig) {
			return db.IntentBlockedEgressScope
		}
	}
	// Only treat CONNECT 403/407 tunnel refusals as scope denials; 502/503/504
	// indicate upstream or DNS failures, not policy blocks.
	if strings.Contains(msg, "connect tunnel failed") &&
		!strings.Contains(msg, "response 502") &&
		!strings.Contains(msg, "response 503") &&
		!strings.Contains(msg, "response 504") {
		return db.IntentBlockedEgressScope
	}
	raw := strings.ReplaceAll(err.Error(), "\x00", "")
	line := strings.TrimSpace(strings.SplitN(raw, "\n", 2)[0])
	if len(line) > 160 {
		line = line[:160]
		for len(line) > 0 && !utf8.ValidString(line) {
			line = line[:len(line)-1]
		}
	}
	if line == "" {
		return ""
	}
	return "worker_error: " + line
}
