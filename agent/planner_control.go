package agent

import (
	"context"
	"os"
	"strings"
)

// PlannerCompactViewEnv enables the experimental compact planner context. It
// implements the "blackboard as dashboard, not reasoning interface" direction:
// the planner still gets the control state (goals, queue, frontier counts,
// findings, gate constants, leases), while historical graph lists are requested
// on demand through the existing read tools.
const PlannerCompactViewEnv = "ARTEX_PLANNER_COMPACT_VIEW"

// plannerCompactViewLeadSuffix tells the planner why some fields are absent so
// the missing lists are not read as an empty graph.
const plannerCompactViewLeadSuffix = "\n\n[Compact control-state view]: historical graph lists (recent facts, finished intents, cold digests, related tasks, planning continuations) are omitted from this round. Use graph_overview, list_facts, list_findings, list_planning_continuations or node_detail when you need historical detail."

func plannerCompactViewEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(PlannerCompactViewEnv))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// plannerControlOverviewKeys is the allowlist retained in compact mode. It keeps
// the task contract, goals, queue state, coverage signals, findings and guard
// state, and drops the growing history lists that the planner can query on demand.
var plannerControlOverviewKeys = []string{
	"task", "goals", "hints", "task_credentials", "task_credentials_note",
	"frontier_ready", "goals_total", "open_goals_total", "goals_order", "goals_count_error",
	"open_intents", "running_intents",
	"paused_intents", "paused_intents_total", "paused_intents_error", "paused_work_instruction",
	"frontier_open", "done_intents_total",
	"findings_total", "finding_list", "facts", "stagnation_warning", "coverage",
	"capabilities_held", "capabilities_required", "capabilities_closed",
	"gate_constants", "open_hypotheses", "closed_hypotheses", "mutation_leases",
}

// compactPlannerControlOverview returns the allowlisted control-state subset of a
// full graph overview. It does not mutate the input map.
func compactPlannerControlOverview(full map[string]any) map[string]any {
	out := make(map[string]any, len(plannerControlOverviewKeys))
	for _, key := range plannerControlOverviewKeys {
		if value, ok := full[key]; ok {
			out[key] = value
		}
	}
	return out
}

// plannerOverviewData selects the planner's overview payload for one round and
// reports whether compact mode was used.
func plannerOverviewData(ctx context.Context, tsx *ToolSet) (map[string]any, bool) {
	full := tsx.graphOverviewDataFor(ctx, true)
	if !plannerCompactViewEnabled() {
		return full, false
	}
	return compactPlannerControlOverview(full), true
}

func appendCompactPlannerLead(lead string, compact bool) string {
	if !compact {
		return lead
	}
	return lead + plannerCompactViewLeadSuffix
}
