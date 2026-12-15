package agent

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const (
	observationBlindspotScanLimit = 500
	observationBlindspotMaxItems  = 12
	observationBlindspotMaxDims   = 8
)

// ObservationBlindspot is one negative/scoped observation that still names
// untested dimensions in its record_fact observation_scope.
type ObservationBlindspot struct {
	FactID     int64
	Outcome    string
	Host       string
	Path       string
	Method     string
	Actor      string
	StatusCode *int
	Untested   []string
}

// observationBlindspots reads recent facts and returns the newest unique
// observation_scope entries that still list untested_dimensions. The list is
// advisory control state: it keeps a scoped negative visible after it leaves the
// recent-facts window, without pretending that a summary closed the untested
// dimensions.
func observationBlindspots(ts *db.ExplorationStore, limit int) []ObservationBlindspot {
	if ts == nil || limit <= 0 {
		return nil
	}
	facts, err := ts.ListByKind(db.KindFact, observationBlindspotScanLimit)
	if err != nil {
		return nil
	}
	seenScope := map[string]bool{}
	out := make([]ObservationBlindspot, 0, limit)
	for _, n := range facts {
		if n == nil || n.State == "superseded" || n.State == "dismissed" || n.State == "deleted" {
			continue
		}
		var payload struct {
			Outcome          string                `json:"outcome"`
			ObservationScope *FactObservationScope `json:"observation_scope"`
		}
		if json.Unmarshal(n.Payload, &payload) != nil {
			continue
		}
		scope, err := normalizeFactObservationScope(payload.ObservationScope)
		if err != nil || scope == nil {
			continue
		}
		key := strings.Join([]string{
			strings.ToLower(strings.TrimSpace(scope.Host)),
			strings.TrimSpace(scope.Path),
			strings.ToUpper(strings.TrimSpace(scope.Method)),
			strings.ToLower(strings.TrimSpace(scope.Actor)),
		}, "\x00")
		if seenScope[key] {
			continue
		}
		// The newest observation for this scope is authoritative: if it no longer
		// records untested dimensions, older entries for the same scope are stale.
		seenScope[key] = true
		if len(scope.UntestedDimensions) == 0 {
			continue
		}
		dims := scope.UntestedDimensions
		if len(dims) > observationBlindspotMaxDims {
			dims = dims[:observationBlindspotMaxDims]
		}
		out = append(out, ObservationBlindspot{
			FactID:     n.ID,
			Outcome:    strings.TrimSpace(payload.Outcome),
			Host:       scope.Host,
			Path:       scope.Path,
			Method:     scope.Method,
			Actor:      scope.Actor,
			StatusCode: scope.StatusCode,
			Untested:   append([]string(nil), dims...),
		})
		if len(out) == limit {
			break
		}
	}
	return out
}

func renderObservationBlindspots(items []ObservationBlindspot, env dataEnvelope) string {
	if len(items) == 0 {
		return ""
	}
	lines := make([]string, 0, len(items))
	for _, b := range items {
		var scope []string
		if b.Host != "" {
			scope = append(scope, "host="+b.Host)
		}
		if b.Path != "" {
			scope = append(scope, "path="+b.Path)
		}
		if b.Method != "" {
			scope = append(scope, "method="+b.Method)
		}
		if b.Actor != "" {
			scope = append(scope, "actor="+b.Actor)
		}
		if b.StatusCode != nil {
			scope = append(scope, fmt.Sprintf("status=%d", *b.StatusCode))
		}
		if b.Outcome != "" {
			scope = append(scope, "outcome="+b.Outcome)
		}
		line := fmt.Sprintf("- fact #%d", b.FactID)
		if len(scope) > 0 {
			line += " (" + strings.Join(scope, ", ") + ")"
		}
		line += ": untested: " + strings.Join(b.Untested, "; ")
		lines = append(lines, line)
	}
	return "\n\n[Scoped observation blind spots (observation_scope.untested_dimensions; these remain untested until a newer fact or coverage entry proves otherwise)]:\n" +
		env.wrap("observation_blindspots", strings.Join(lines, "\n"))
}

func observationBlindspotBlock(ts *db.ExplorationStore, env dataEnvelope) string {
	return renderObservationBlindspots(observationBlindspots(ts, observationBlindspotMaxItems), env)
}
