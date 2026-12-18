package server

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// blockedReasonFromError returns a short, sanitized reason for a blocked run so
// the planner, the wait validator and the UI see why instead of an anonymous
// block. Egress refusals get a stable code that an operator scope approval
// reopens.
func blockedReasonFromError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	for _, sig := range []string{"not in task scope", "egress denied", "connect tunnel failed"} {
		if strings.Contains(msg, sig) {
			return db.IntentBlockedEgressScope
		}
	}
	line := strings.TrimSpace(strings.SplitN(err.Error(), "\n", 2)[0])
	if len(line) > 160 {
		line = line[:160]
	}
	if line == "" {
		return ""
	}
	return "worker_error: " + line
}
