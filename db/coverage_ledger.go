package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Coverage ledger, layer A: what the task graph already says about which risk classes were looked
// at. Everything here is derived and read-only. A class is "finding_reported" when a confirmed
// finding of that class exists, "goal_met" when a goal of that class was marked met (a decision of
// the planner agent, labelled so), and "unexamined" otherwise. No status is ever derived from the
// absence of a finding: a class without a finding is a gap, not a clean result.

// Statuses of a class and the basis of the two that leave the gap list.
const (
	CoverageFindingReported = "finding_reported"
	CoverageGoalMet         = "goal_met"
	CoverageUnexamined      = "unexamined"

	CoverageBasisDerived     = "derived"
	CoverageBasisAgentJudged = "agent_judged"
)

// Completeness values of the run the ledger describes.
const (
	CoverageComplete   = "complete"
	CoverageInProgress = "in_progress"
	CoveragePaused     = "paused"
	CoverageTimeout    = "timeout"
	CoverageFailed     = "failed"
)

// coverageOtherClass is the bucket for a class name outside the allowed alphabet or length.
const coverageOtherClass = "other"

var coverageClassRe = regexp.MustCompile(`^[a-z0-9 _./+-]{1,64}$`)

// CoverageGoalIn is one goal of the task as the builder sees it. No goal text is carried.
type CoverageGoalIn struct {
	ID          int64
	State       string // open | met | abandoned
	Class       string // raw vulnclass of the goal; empty = unclassified
	EvidenceIDs []int64
}

// CoverageFindingIn is a count of confirmed findings of one raw class.
type CoverageFindingIn struct {
	Class string
	Count int
}

// CoverageInputs is everything the builder reads. The loader fills it; tests build it directly.
type CoverageInputs struct {
	Goals    []CoverageGoalIn
	Findings []CoverageFindingIn // confirmed findings only
	Intents  map[string]int      // intent count by state
	Asset    *Coverage           // existing asset coverage; nil = not read

	Status      string // persisted task status
	Paused      bool
	FirstRunAt  int64 // unix seconds, 0 = unset
	DeadlineAt  int64
	CompletedAt int64

	// BudgetWouldStop is set by the caller from the live budget ledger when a 100 % line was
	// crossed. It is an observation flag, not an end reason.
	BudgetWouldStop bool
}

// CoverageClass is the status of one risk class.
type CoverageClass struct {
	Class       string  `json:"class"`
	Status      string  `json:"status"`
	Basis       string  `json:"basis,omitempty"`
	Findings    int     `json:"findings"`
	Goals       int     `json:"goals"`
	GoalsMet    int     `json:"goals_met"`
	EvidenceIDs []int64 `json:"evidence_ids"`
}

// CoverageIntents counts intents by state. LeftOpen is exhausted + blocked + stopped + open + paused.
type CoverageIntents struct {
	ByState  map[string]int `json:"by_state"`
	LeftOpen int            `json:"left_open"`
}

// CoverageAssets repeats the two asset coverage numbers the report needs.
type CoverageAssets struct {
	Denominator int `json:"denominator"`
	Tested      int `json:"tested"`
}

// CoverageLedger is the layer A answer.
type CoverageLedger struct {
	Classes           []CoverageClass `json:"classes"`
	Gaps              []string        `json:"gaps"`
	UnclassifiedGoals int             `json:"unclassified_goals"`
	Intents           CoverageIntents `json:"intents"`
	Assets            *CoverageAssets `json:"assets,omitempty"`
	Completeness      string          `json:"completeness"`
	BudgetWouldStop   bool            `json:"budget_would_stop"`
	Caveat            string          `json:"caveat"`
}

// NormalizeCoverageClass folds a raw class name: trim, lower-case, collapse white space. A name
// outside [a-z0-9 _./+-]{1,64} goes to the bucket "other". An empty name returns "" (no class).
func NormalizeCoverageClass(raw string) string {
	s := strings.ToLower(strings.Join(strings.Fields(raw), " "))
	if s == "" {
		return ""
	}
	if !coverageClassRe.MatchString(s) {
		return coverageOtherClass
	}
	return s
}

// BuildCoverageLedger derives the ledger from the inputs. It is pure.
func BuildCoverageLedger(in CoverageInputs) CoverageLedger {
	byClass := map[string]*CoverageClass{}
	get := func(name string) *CoverageClass {
		c := byClass[name]
		if c == nil {
			c = &CoverageClass{Class: name, Status: CoverageUnexamined, EvidenceIDs: []int64{}}
			byClass[name] = c
		}
		return c
	}
	out := CoverageLedger{Classes: []CoverageClass{}, Gaps: []string{}}
	for _, g := range in.Goals {
		name := NormalizeCoverageClass(g.Class)
		if name == "" {
			out.UnclassifiedGoals++
			continue
		}
		c := get(name)
		c.Goals++
		if g.State == "met" {
			c.GoalsMet++
			c.EvidenceIDs = append(c.EvidenceIDs, g.EvidenceIDs...)
		}
	}
	for _, f := range in.Findings {
		if f.Count <= 0 {
			continue
		}
		name := NormalizeCoverageClass(f.Class)
		if name == "" {
			name = coverageOtherClass
		}
		get(name).Findings += f.Count
	}
	for _, c := range byClass {
		switch {
		case c.Findings > 0:
			c.Status, c.Basis = CoverageFindingReported, CoverageBasisDerived
		case c.GoalsMet > 0:
			c.Status, c.Basis = CoverageGoalMet, CoverageBasisAgentJudged
		}
		sort.Slice(c.EvidenceIDs, func(i, j int) bool { return c.EvidenceIDs[i] < c.EvidenceIDs[j] })
		out.Classes = append(out.Classes, *c)
	}
	sort.Slice(out.Classes, func(i, j int) bool { return out.Classes[i].Class < out.Classes[j].Class })
	for _, c := range out.Classes {
		if c.Status == CoverageUnexamined {
			out.Gaps = append(out.Gaps, c.Class)
		}
	}

	out.Intents.ByState = map[string]int{}
	for st, n := range in.Intents {
		out.Intents.ByState[st] = n
		switch st {
		case "exhausted", "blocked", "stopped", "open", "paused":
			out.Intents.LeftOpen += n
		}
	}
	if in.Asset != nil {
		out.Assets = &CoverageAssets{Denominator: in.Asset.Denominator, Tested: in.Asset.Tested}
	}
	out.BudgetWouldStop = in.BudgetWouldStop
	out.Completeness, out.Caveat = coverageCompleteness(in)
	return out
}

// coverageCompleteness maps the task lifecycle to a completeness value and its caveat. The budget
// flag adds a sentence and never changes the value.
func coverageCompleteness(in CoverageInputs) (string, string) {
	var v, caveat string
	switch {
	case in.Status == "timeout":
		v, caveat = CoverageTimeout, "The run ended at its time limit. Classes listed as unexamined were not examined before it ended; no finding does not mean no issue."
	case in.Status == "failed":
		v, caveat = CoverageFailed, "The run failed before it finished. Classes listed as unexamined were not examined; no finding does not mean no issue."
	case in.Status == "done":
		v, caveat = CoverageComplete, "The run finished. Coverage shows what the run examined; no finding does not mean no issue."
		if in.DeadlineAt > 0 && in.CompletedAt > in.DeadlineAt {
			caveat = "The run finished after its deadline. Coverage shows what the run examined; no finding does not mean no issue."
		}
	case in.Paused || in.Status == "paused":
		v, caveat = CoveragePaused, "The run is paused. Classes listed as unexamined have not been examined yet; no finding does not mean no issue."
	default:
		v, caveat = CoverageInProgress, "The run has not finished. Classes listed as unexamined have not been examined yet; no finding does not mean no issue."
	}
	if in.BudgetWouldStop {
		caveat += " A candidate budget limit was crossed during the run (observation only, nothing was stopped)."
	}
	return v, caveat
}

// LoadCoverageInputs reads, for one task, its goals with their evidence, the confirmed findings by
// class, the intents by state, the existing asset coverage and the lifecycle. It writes nothing.
// Goal text is never read. An unknown task is an error.
func (d *DB) LoadCoverageInputs(taskID int64) (CoverageInputs, error) {
	var in CoverageInputs
	var expID int64
	var first, deadline, completed sql.NullFloat64
	var coverageOn bool
	err := d.QueryRow(`SELECT exploration_id, status, paused,
       EXTRACT(EPOCH FROM first_run_at), EXTRACT(EPOCH FROM deadline_at), EXTRACT(EPOCH FROM completed_at),
       coverage_enabled
FROM tasks WHERE id=$1`, taskID).Scan(&expID, &in.Status, &in.Paused, &first, &deadline, &completed, &coverageOn)
	if err != nil {
		return CoverageInputs{}, fmt.Errorf("coverage ledger: read task %d: %w", taskID, err)
	}
	in.FirstRunAt, in.DeadlineAt, in.CompletedAt = int64(first.Float64), int64(deadline.Float64), int64(completed.Float64)

	rows, err := d.Query(`SELECT g.id, g.state, COALESCE(g.payload->>'vulnclass',''),
       COALESCE(json_agg(e.src_id ORDER BY e.src_id) FILTER (WHERE e.src_id IS NOT NULL), '[]')::text
FROM exploration_nodes g
LEFT JOIN exploration_edges e ON e.dst_id=g.id AND e.rel=$2 AND e.exploration_id=g.exploration_id
WHERE g.exploration_id=$1 AND g.kind='goal'
GROUP BY g.id ORDER BY g.id`, expID, RelProves)
	if err != nil {
		return CoverageInputs{}, fmt.Errorf("coverage ledger: read goals of task %d: %w", taskID, err)
	}
	for rows.Next() {
		var g CoverageGoalIn
		var ev string
		if err := rows.Scan(&g.ID, &g.State, &g.Class, &ev); err != nil {
			rows.Close()
			return CoverageInputs{}, fmt.Errorf("coverage ledger: scan goal: %w", err)
		}
		if err := json.Unmarshal([]byte(ev), &g.EvidenceIDs); err != nil {
			rows.Close()
			return CoverageInputs{}, fmt.Errorf("coverage ledger: goal %d evidence: %w", g.ID, err)
		}
		in.Goals = append(in.Goals, g)
	}
	if err := rows.Close(); err != nil {
		return CoverageInputs{}, err
	}
	if err := rows.Err(); err != nil {
		return CoverageInputs{}, fmt.Errorf("coverage ledger: read goals of task %d: %w", taskID, err)
	}

	if in.Findings, err = coverageCounts(d, expID, `SELECT COALESCE(payload->>'vulnclass',''), count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='finding' AND state='confirmed' GROUP BY 1 ORDER BY 1`, func(k string, n int) CoverageFindingIn {
		return CoverageFindingIn{Class: k, Count: n}
	}); err != nil {
		return CoverageInputs{}, fmt.Errorf("coverage ledger: read findings of task %d: %w", taskID, err)
	}
	in.Intents = map[string]int{}
	if _, err = coverageCounts(d, expID, `SELECT state, count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' GROUP BY 1`, func(k string, n int) struct{} {
		in.Intents[k] = n
		return struct{}{}
	}); err != nil {
		return CoverageInputs{}, fmt.Errorf("coverage ledger: read intents of task %d: %w", taskID, err)
	}
	if coverageOn {
		if in.Asset, err = d.Assets().TaskCoverageWithSources(taskID); err != nil {
			return CoverageInputs{}, fmt.Errorf("coverage ledger: read asset coverage of task %d: %w", taskID, err)
		}
	}
	return in, nil
}

// coverageCounts runs a (key, count) query for one exploration and maps each row.
func coverageCounts[T any](d *DB, expID int64, query string, mk func(string, int) T) ([]T, error) {
	rows, err := d.Query(query, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out = append(out, mk(k, n))
	}
	return out, rows.Err()
}
