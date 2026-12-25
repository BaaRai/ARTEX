package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func compactPlanningContinuation(n *db.Node) map[string]any {
	m := compactNode(n)
	var payload map[string]any
	_ = json.Unmarshal(n.Payload, &payload)
	for _, key := range []string{"outcome", "checkpoint", "revisit_condition", "test_dimension", "supersedes"} {
		if value, ok := payload[key]; ok {
			m[key] = value
		}
	}
	for key, limit := range map[string]int{"summary": 200, "checkpoint": 800, "revisit_condition": 400, "test_dimension": 200} {
		if text, ok := m[key].(string); ok && len([]rune(text)) > limit {
			m[key] = string([]rune(text)[:limit]) + "…"
			m["truncated"] = true
		}
	}
	delete(m, "tested_asset_ids")
	return m
}

// openContinuations is one page of the store's continuation candidates without the
// checkpoints that were already continued to the end. The whole list is read, since
// total and the cursor have to count what is left, in pages of 50 candidates.
func (t *ToolSet) openContinuations(ctx context.Context, before int64, limit int, q string) (nodes []*db.Node, total int, more bool, err error) {
	for cursor, next := int64(0), true; next; {
		var page []*db.Node
		page, _, next, err = t.ts.PlanningContinuations(ctx, cursor, 50, q)
		if err != nil || len(page) == 0 {
			return nodes, total, more, err
		}
		cursor = page[len(page)-1].ID
		closed, err := closedCheckpoints(t.ts, page)
		if err != nil {
			return nil, 0, false, err
		}
		for _, n := range page {
			if closed[n.ID] {
				continue
			}
			total++
			if before > 0 && n.ID >= before {
				continue
			}
			if len(nodes) == limit {
				more = true
				continue
			}
			nodes = append(nodes, n)
		}
	}
	return nodes, total, more, nil
}

// closedCheckpoints returns the checkpoints whose remaining work was done. The
// latest finished intent derived from a checkpoint decides: done closes it, while
// exhausted, blocked or stopped leaves it to be continued. An automatic checkpoint
// is also closed while its own intent is run again, and once that ended done; a
// worker may end done after recording an incomplete fact, so that says nothing of
// the others.
// A blocked fact waits for its condition, which no other intent settles.
func closedCheckpoints(ts *db.ExplorationStore, nodes []*db.Node) (map[int64]bool, error) {
	ids := make([]int64, 0, len(nodes))
	auto := map[int64]bool{}
	for _, n := range nodes {
		var p struct {
			Outcome string `json:"outcome"`
		}
		if _ = json.Unmarshal(n.Payload, &p); p.Outcome == "blocked" {
			continue
		}
		ids = append(ids, n.ID)
		auto[n.ID] = isAutoCheckpoint(n)
	}
	edges, err := ts.EdgesTouching(ids)
	if err != nil {
		return nil, err
	}
	continues := map[int64][]int64{} // intent id -> checkpoints it was derived from
	wrote := map[int64][]int64{}     // intent id -> automatic checkpoints of that intent
	var intentIDs []int64
	for _, e := range edges {
		if _, ok := auto[e.From]; ok && e.Rel == db.RelDerivedFrom {
			continues[e.To] = append(continues[e.To], e.From)
			intentIDs = append(intentIDs, e.To)
		}
		if auto[e.To] && e.Rel == db.RelYields {
			wrote[e.From] = append(wrote[e.From], e.To)
			intentIDs = append(intentIDs, e.From)
		}
	}
	intents, err := ts.NodesByIDs(intentIDs) // in id order: the latest one decides last
	if err != nil {
		return nil, err
	}
	closed := map[int64]bool{}
	for _, in := range intents {
		switch in.State {
		case "done", "exhausted", "blocked", "stopped":
			for _, id := range continues[in.ID] {
				closed[id] = in.State == "done"
			}
		}
	}
	for _, in := range intents {
		unfinished := in.State == "exhausted" || in.State == "blocked" || in.State == "stopped"
		for _, id := range wrote[in.ID] {
			closed[id] = closed[id] || !unfinished
		}
	}
	return closed, nil
}

func (t *ToolSet) planningContinuations(ctx context.Context, before int64, limit int, q string) (map[string]any, error) {
	if limit <= 0 {
		limit = 10
	}
	nodes, total, more, err := t.openContinuations(ctx, before, min(limit, 50), q)
	if err != nil {
		return nil, err
	}
	entries := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		entries = append(entries, compactPlanningContinuation(n))
	}
	out := map[string]any{"candidates": entries, "total": total, "has_more": more, "instruction": "Older incomplete checkpoints/blockers across the full graph. A checkpoint whose latest finished continuation ended done is left out. Read relevant node_detail evidence and check open goals, newer evidence, paused/scheduled/running work before acting. A candidate is not proof that work remains or that waiting is justified. Do not repeat completed work."}
	if more && len(nodes) > 0 {
		out["next_before"] = nodes[len(nodes)-1].ID
	}
	return out, nil
}
func (t *ToolSet) planningFocusOverview(ctx context.Context, out map[string]any) {
	total, open, err := t.ts.PlanningGoalCounts(ctx)
	if err != nil {
		out["goals_count_error"] = "Goal counts unavailable; do not infer completion from the recent window."
	} else {
		out["goals_total"] = total
		out["open_goals_total"] = open
		out["goals_order"] = "open goals first; if open_goals_total exceeds visible open entries, use list_goals with state=open and pagination"
	}
	focus, err := t.planningContinuations(ctx, 0, 10, "")
	if err != nil {
		out["planning_continuations_error"] = "Continuation candidates unavailable; a missing view is not completion."
	} else {
		out["planning_continuations"] = focus
	}

	if cap := t.effectiveParallelSlots(); cap > 0 {
		if used, err := t.activeParallelIntentSlots(time.Now()); err == nil {
			avail := cap - used
			if avail < 0 {
				avail = 0
			}
			out["parallel_slots_limit"] = cap
			out["parallel_slots_used"] = used
			out["parallel_slots_available"] = avail
		}
	}
}
func (t *ToolSet) listPlanningContinuations() actool.CoreTool {
	return t.readExpTool("list_planning_continuations", "Find older incomplete checkpoints and evidenced blocker candidates across the entire task graph, including records outside recent windows and folded in digests. Read node_detail before judging relevance; this is not a queue or automatic permission to repeat work.", obj(map[string]any{"before": intp("older-than node ID cursor"), "limit": intp("default 10, maximum 50"), "q": str("optional keyword in full fact metadata, including checkpoint and revisit condition")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var a struct {
			Before int64
			Limit  int
			Q      string
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			return actool.Errorf("invalid continuation query"), nil
		}
		out, err := t.planningContinuations(ctx, a.Before, a.Limit, a.Q)
		if err != nil {
			return actool.Result{}, err
		}
		return jsonResult(out)
	})
}

func listGoalsSchema() map[string]any {
	return obj(map[string]any{"state": str("optional open or met"), "page": intp("1-based page"), "limit": intp("page size, default 100, max 200")})
}

// SetMaxParallelSlots caps how many live (open + running) non-future-scheduled
// intents may coexist on this ToolSet so shallow planner parallelism cannot
// exhaust local LLM KV-cache slots. Passing n <= 0 clears the explicit cap and
// falls back to ARTEX_LLM_MAX_PARALLEL_SLOTS (0 = unlimited, preserving default
// behavior).
func (t *ToolSet) SetMaxParallelSlots(n int) {
	if n <= 0 {
		t.maxParallelSlots = 0
		return
	}
	t.maxParallelSlots = n
}

func parallelSlotCapFromEnv() int {
	raw := strings.TrimSpace(os.Getenv("ARTEX_LLM_MAX_PARALLEL_SLOTS"))
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (t *ToolSet) effectiveParallelSlots() int {
	if t != nil && t.maxParallelSlots > 0 {
		return t.maxParallelSlots
	}
	return parallelSlotCapFromEnv()
}

func isFutureScheduledIntent(payload json.RawMessage, now time.Time) bool {
	if len(payload) == 0 {
		return false
	}
	var p struct {
		NotBefore string `json:"not_before"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || strings.TrimSpace(p.NotBefore) == "" {
		return false
	}
	ts, err := time.Parse(time.RFC3339, strings.TrimSpace(p.NotBefore))
	if err != nil {
		return false
	}
	return ts.After(now)
}

// countActiveParallelIntentSlots counts open/running intents that compete for
// live worker/LLM slots right now (excluding finished states and future
// not_before scheduled intents).
func countActiveParallelIntentSlots(nodes []*db.Node, now time.Time) int {
	active := 0
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if n.State != "open" && n.State != "running" {
			continue
		}
		if isFutureScheduledIntent(n.Payload, now) {
			continue
		}
		active++
	}
	return active
}

func (t *ToolSet) activeParallelIntentSlots(now time.Time) (int, error) {
	if t == nil || t.ts == nil {
		return 0, nil
	}
	ns, err := t.ts.ListAllByKind(db.KindIntent, 200)
	if err != nil {
		return 0, err
	}
	return countActiveParallelIntentSlots(ns, now), nil
}

func checkParallelSlotLimit(active, cap int, notBefore string, now time.Time) error {
	if cap <= 0 {
		return nil
	}
	if strings.TrimSpace(notBefore) != "" {
		if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(notBefore)); err == nil && ts.After(now) {
			return nil
		}
	}
	if active >= cap {
		return fmt.Errorf("parallel worker slot cap reached (%d/%d open or running intents); wait for active workers to finish or steer/kill an existing intent before dispatching more", active, cap)
	}
	return nil
}

func (t *ToolSet) checkParallelSlotCap(it intentItem) error {
	cap := t.effectiveParallelSlots()
	if cap <= 0 {
		return nil
	}
	now := time.Now()
	active, err := t.activeParallelIntentSlots(now)
	if err != nil {
		return nil // fail open on transient read error, matching checkDuplicateIntent
	}
	return checkParallelSlotLimit(active, cap, it.NotBefore, now)
}
