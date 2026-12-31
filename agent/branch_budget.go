package agent

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A budget of model turns for each hypothesis, or for each place of an intent without one.
// The host budget compares hosts, so it says nothing on a task with a single host, where one
// dead end can take a large part of the run. A branch that spent its budget since its last
// verified result goes later among the ready intents, and the planner is told to decide on
// it. Nothing is refused or stopped.

const (
	verifyBudgetTurns   = 60 // default of ARTEX_VERIFY_BUDGET_TURNS
	verifyBudgetShown   = 3  // branches a planner round is told about
	verifyBudgetIntents = 5  // intents named for each of them
	verifyBudgetCuts    = 4  // most that a branch is moved back by
)

// VerifyBudgetTurns is the budget of a branch: ARTEX_VERIFY_BUDGET_TURNS, 0 = none.
func VerifyBudgetTurns() int {
	return envIntInRange("ARTEX_VERIFY_BUDGET_TURNS", verifyBudgetTurns, 0, 10000)
}

// Branch is what the turns of an intent are counted for: its hypothesis, else its place.
type Branch struct {
	Hypothesis int64
	Path       db.PuctPath
}

// intentBranch returns the branch of an intent at path. An intent that names neither a
// hypothesis nor a route or a vector has none: a whole host is not one idea.
func intentBranch(in *db.Node, path db.PuctPath) (Branch, bool) {
	var p map[string]any
	_ = json.Unmarshal(in.Payload, &p)
	if id := extractIntentHypothesisID(p); id > 0 {
		return Branch{Hypothesis: id}, true
	}
	return Branch{Path: path}, path.Route != "" || path.Leaf != ""
}

// SpentBranch is a branch over its budget.
type SpentBranch struct {
	Branch
	Text    string  // of the hypothesis
	Turns   int     // since the last verified result
	Intents []int64 // that made them, newest first
}

// SpentBranches returns the branches with more than budget turns since their last gain, the
// largest first. runs come newest first and paths are their places. A closed hypothesis is
// settled, and the turns before one was reopened no longer count.
func SpentBranches(runs []db.IntentTurns, paths []db.PuctPath, hypotheses []*db.Node, budget int) []SpentBranch {
	if budget <= 0 {
		return nil
	}
	known := map[int64]hypothesisPayload{}
	for _, n := range hypotheses {
		if p, ok := isHypothesisNode(n); ok {
			known[n.ID] = p
		}
	}
	var all []*SpentBranch
	index := map[Branch]*SpentBranch{}
	settled := map[Branch]bool{} // what is older no longer counts
	for i, r := range runs {
		key, ok := intentBranch(r.Intent, paths[i])
		h := known[key.Hypothesis]
		if !ok || settled[key] || h.Status == "closed" {
			continue
		}
		if at, err := time.Parse(time.RFC3339, h.ReopenedAt); err == nil && r.Intent.CreatedAt.Before(at) {
			continue
		}
		b := index[key]
		if b == nil {
			b = &SpentBranch{Branch: key, Text: h.Hypothesis}
			index[key], all = b, append(all, b)
		}
		if r.Turns > 0 {
			b.Turns += r.Turns
			b.Intents = append(b.Intents, r.Intent.ID)
		}
		settled[key] = r.Gained
	}
	var out []SpentBranch
	for _, b := range all {
		if b.Turns > budget {
			out = append(out, *b)
		}
	}
	slices.SortStableFunc(out, func(a, b SpentBranch) int { return cmp.Compare(b.Turns, a.Turns) })
	return out
}

// BranchCuts returns how many times the branch of an intent spent the budget, 4 at most:
// each halves its share in the ranking (db.PuctItem).
func BranchCuts(spent []SpentBranch, in *db.Node, path db.PuctPath, budget int) int {
	key, _ := intentBranch(in, path)
	if i := slices.IndexFunc(spent, func(b SpentBranch) bool { return b.Branch == key }); i >= 0 && budget > 0 {
		return min(spent[i].Turns/budget, verifyBudgetCuts)
	}
	return 0
}

const verifyBudgetNote = "Advice, not a limit. Each of these branches used more model turns than its budget since its last verified result, and its ready intents go later. Decide on each now: close the hypothesis with its reason and pivot to another mechanism, surface or actor, or name the new observation that is worth one more test."

// verifyBudgetSignal is the entry of the overview for the branches over their budget.
func verifyBudgetSignal(spent []SpentBranch) map[string]any {
	branches := make([]map[string]any, 0, verifyBudgetShown)
	for _, b := range spent[:min(len(spent), verifyBudgetShown)] {
		m := map[string]any{"turns": b.Turns, "intents": b.Intents[:min(len(b.Intents), verifyBudgetIntents)]}
		if b.Hypothesis > 0 {
			m["hypothesis_id"] = b.Hypothesis
		}
		for key, text := range map[string]string{
			"hypothesis": b.Text, "host": plainHost(b.Path.Host), "route": b.Path.Route, "vector": b.Path.Leaf,
		} {
			if text = sanitizeReassessmentText(text, 100); text != "" {
				m[key] = text
			}
		}
		branches = append(branches, m)
	}
	return map[string]any{"note": verifyBudgetNote, "budget_turns": VerifyBudgetTurns(), "branches": branches}
}
