package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// SetStagnationEntries wires the source of the planner's current stagnation
// warnings (graph_overview's stagnation_warning.directions) so add_intent can
// enforce what the prompt warns about: a direction or host the perceptor has
// flagged as stagnating is refused unless the intent carries new evidence.
// nil (the default) disables the guard and leaves the prompt warning as the
// only signal. The server wires it per task; graph_overview also records its
// own computation as a fallback for callers without a source.
func (t *ToolSet) SetStagnationEntries(fn func() []map[string]any) {
	if t != nil {
		t.stagnationEntries = fn
	}
}

// SetStagnationEntries wires the stagnation source for the planner's ToolSet
// (see ToolSet.SetStagnationEntries). The server sets it from the task's
// exploration graph; nil leaves the guard on graph_overview's snapshot.
func (p *Planner) SetStagnationEntries(fn func() []map[string]any) { p.stagnationEntries = fn }

// rememberStagnationSnapshot records the entries graph_overview just computed
// for this planner round, so add_intent enforces exactly what the planner saw.
// An explicitly wired source (SetStagnationEntries) stays authoritative.
func (t *ToolSet) rememberStagnationSnapshot(entries []map[string]any) {
	if t != nil {
		t.stagnationSnapshot = entries
	}
}

// currentStagnationEntries returns the entries the guard matches against: the
// wired source when present, else the latest graph_overview computation.
func (t *ToolSet) currentStagnationEntries() []map[string]any {
	if t == nil {
		return nil
	}
	if t.stagnationEntries != nil {
		return t.stagnationEntries()
	}
	return t.stagnationSnapshot
}

// PlannerStagnationEntries computes the planner-visible stagnation warnings for
// a task's exploration graph with the same perceptor and context graph_overview
// uses. The server uses it as the add_intent guard's source so the guard works
// even before (or without) an overview call in the round.
func PlannerStagnationEntries(ctx context.Context, ts *db.ExplorationStore, taskID int64) []map[string]any {
	if ts == nil {
		return nil
	}
	// The overview reads task credentials and other task-scoped facts: without
	// the task id this callback would judge the same graph with less context
	// than the planner's own overview and could give it a different verdict.
	tsx := NewToolSet(ts, "planner")
	tsx.SetTaskID(taskID)
	overview := tsx.graphOverviewDataFor(ctx, true)
	warn, _ := overview["stagnation_warning"].(map[string]any)
	dirs, _ := warn["directions"].([]map[string]any)
	return dirs
}

// directionGroupKey is the fingerprint plus the explicit dimensions the
// stagnation matcher distinguishes: routes, endpoints, query parameters and
// actors. Digit collapsing alone would group /v1/status, /v2/status and
// /v3/status as one repeated direction, and a repeat of the earliest route
// would then refuse that same route although only one run tested it. The host
// stays out of the key on purpose: one direction repeated across hosts is one
// repeated approach, and the entry carries the earliest intent's host (see
// TestDetectInfoGainStagnationUpdatesHostForEarlierIntent) so a gain on another
// host cannot disarm it; the matcher separately refuses only the same host.
func directionGroupKey(summary string) string {
	var b strings.Builder
	b.WriteString(normalizeDirection(summary))
	for _, set := range []map[string]struct{}{
		intentExplicitPaths(summary),
		intentExplicitEndpoints(summary),
		intentExplicitURLTargets(summary),
		intentExplicitMethodRoutes(summary),
		intentExplicitQueryParams(summary),
		intentExplicitActors(summary),
	} {
		keys := make([]string, 0, len(set))
		for k := range set {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte(0)
		b.WriteString(strings.Join(keys, ","))
	}
	return b.String()
}

// stagnationIntentMatch returns the entry a new intent re-dispatches, and the
// dimension it matched on ("direction" or "host"). A direction entry matches
// the same normalized direction; a verify_or_close host entry matches any
// intent naming that host. A pivot_surface host entry does NOT refuse: it
// means surfaces (unlocked chains, blindspots) remain there, so the planner is
// expected to pivot on the same host rather than stop.
func stagnationIntentMatch(entries []map[string]any, summary, host string) (map[string]any, string) {
	fp := normalizeDirection(summary)
	for _, e := range entries {
		if dir, ok := e["direction"].(string); ok && dir != "" {
			if fp != "" && normalizeDirection(dir) == fp {
				// normalizeDirection collapses digit runs, so the same wording
				// on another host (Inspect 10.0.0.5 vs 10.0.0.6) is a different
				// direction. Compare hosts and explicit routes when both name one.
				if h := extractIntentHost(nil, dir); h != "" && host != "" && !strings.EqualFold(h, host) {
					continue
				}
				if dirHosts, sumHosts := intentExplicitHosts(dir), intentExplicitHosts(summary); len(dirHosts) > 0 && len(sumHosts) > 0 && explicitSetsDiffer(dirHosts, sumHosts) {
					continue
				}
				if explicitSetsDiffer(intentExplicitPaths(dir), intentExplicitPaths(summary)) {
					continue
				}
				// Digits are collapsed by the fingerprint: the same wording
				// on another port or as another actor is different work.
				if explicitSetsDiffer(intentExplicitEndpoints(dir), intentExplicitEndpoints(summary)) {
					continue
				}
				if explicitSetsDiffer(intentExplicitURLTargets(dir), intentExplicitURLTargets(summary)) {
					continue
				}
				if explicitSetsDiffer(intentExplicitMethodRoutes(dir), intentExplicitMethodRoutes(summary)) {
					continue
				}
				// Parameter names are digit-collapsed too: field1 and field2
				// are different injection targets, not a repeat.
				if explicitSetsDiffer(intentExplicitQueryParams(dir), intentExplicitQueryParams(summary)) {
					continue
				}
				if explicitSetsDiffer(intentExplicitActors(dir), intentExplicitActors(summary)) {
					continue
				}
				return e, "direction"
			}
			continue
		}
		h, _ := e["host"].(string)
		if h == "" {
			continue
		}
		matchedHost := host != "" && strings.EqualFold(h, host)
		if !matchedHost {
			for ep := range intentExplicitEndpoints(summary) {
				if epHost, _, err := net.SplitHostPort(ep); err == nil && strings.EqualFold(h, epHost) {
					matchedHost = true
					break
				}
			}
		}
		if !matchedHost {
			for tgt := range intentExplicitURLTargets(summary) {
				if hp, _, ok := strings.Cut(tgt, "/"); ok {
					if epHost, _, err := net.SplitHostPort(hp); err == nil && strings.EqualFold(h, epHost) {
						matchedHost = true
						break
					}
					if strings.EqualFold(h, hp) {
						matchedHost = true
						break
					}
				}
			}
		}
		if !matchedHost {
			continue
		}
		if act, _ := e["action"].(string); act == "verify_or_close" {
			return e, "host"
		}
	}
	return nil, ""
}

// checkStagnationIntent refuses a new intent that re-dispatches a
// stagnation-flagged direction or an exhausted host unless it carries new
// evidence: a hypothesis the intent tests, or a reopen reason plus the new
// evidence itself. It runs after the other creation guards and before anchor
// validation, so a refusal leaves no orphan intent behind.
func (t *ToolSet) checkStagnationIntent(it intentItem) error {
	entries := t.currentStagnationEntries()
	if len(entries) == 0 {
		return nil
	}
	if hid := pid(it.HypothesisID); hid > 0 {
		// The id must name a real hypothesis of this task. An arbitrary number
		// would bypass the guard: the closed-hypothesis check only rejects
		// matching closed ones, so an unknown id proves nothing.
		if n, err := t.ts.GetNode(hid); err == nil && n != nil && n.Kind == db.KindFact {
			var p struct {
				Subtype string `json:"subtype"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.Subtype == db.FactSubtypeHypothesis {
				return nil
			}
		}
	}
	if strings.TrimSpace(it.ReopenReason) != "" && strings.TrimSpace(it.NewEvidence) != "" {
		return nil
	}
	summary := strings.TrimSpace(it.Summary)
	entry, dimension := stagnationIntentMatch(entries, summary, extractIntentHost(nil, summary))
	if entry == nil {
		return nil
	}
	switch dimension {
	case "direction":
		dir, _ := entry["direction"].(string)
		repeats, _ := entry["repeats"].(int)
		since, _ := entry["since"].(int64)
		return fmt.Errorf("intent re-dispatches a stagnation-flagged direction %q (%d finished runs, no information gain since intent #%d): do not run the same approach again. Pivot to an unlocked chain, an untested observation blindspot, or a materially different vulnerability class; if you have genuinely new evidence, carry it on the intent (hypothesis_id, or reopen_reason + new_evidence)", dir, repeats, since)
	default:
		host, _ := entry["host"].(string)
		streak, _ := entry["consecutive_zero_gain"].(int)
		since, _ := entry["since"].(int64)
		return fmt.Errorf("intent targets host %s after %d consecutive zero-gain finished intents with no unlocked chain, open observation blindspot, or active intent left there: do not dispatch more work on this host. Judge or close the goal on existing evidence, or carry new evidence on the intent (hypothesis_id, or reopen_reason + new_evidence) to justify one more attempt (last finished intent #%d)", host, streak, since)
	}
}
