package report

import (
	"errors"
	"fmt"
	"sort"

	"github.com/mkilijanek/artex/db"
)

// Lineage bounds per finding.
const (
	LineageMaxDepth = 64
	LineageMaxNodes = 5000
)

// Roles of a node in a finding's lineage.
const (
	RoleFinding         = "finding"
	RoleProducingIntent = "producing_intent"
	RoleAncestorIntent  = "ancestor_intent"
	RoleAncestorFact    = "ancestor_fact"
	RoleAncestorOther   = "ancestor_other"
)

// Phases of a step relative to the finding anchor.
const (
	PhaseBefore  = "before"
	PhaseAfter   = "after"
	PhaseUnknown = "unknown"
)

// Anchor methods, recorded in the export as anchor_method.
const (
	AnchorReportFindingCall = "report_finding_call"
	AnchorTimestampFallback = "timestamp_fallback"
	AnchorNone              = "none"
)

// Dependency status values, recorded in the export as dependency_status.
const (
	DependencyOK                = "ok"
	DependencyNoNode            = "no_node"
	DependencyNodeMissing       = "node_missing"
	DependencyNoProducingIntent = "no_producing_intent"
	DependencyNoSteps           = "no_steps"
)

// Activity kinds and the tool that records a finding.
const (
	activityToolUse    = "tool_use"
	activityToolResult = "tool_result"
	toolReportFinding  = "report_finding"
)

// LineageNode is one node reached by the backward walk from a finding.
type LineageNode struct {
	NodeID int64
	Kind   string
	State  string
	Depth  int
	Role   string
	// ViaRel and FromNodeID describe the edge on a shortest path towards the
	// finding: the walk reached this node from FromNodeID over an edge of
	// relation ViaRel. Both are zero for the finding itself.
	ViaRel     string
	FromNodeID int64
}

// LineageStep is one tool_use or tool_result row of an intent in a lineage.
type LineageStep struct {
	Activity         db.Activity
	IntentNodeID     int64
	Depth            int
	Role             string
	Phase            string
	PairedActivityID int64 // 0 when the row has no partner
}

// Lineage is the reproduction dependency set of one finding.
type Lineage struct {
	FindingID        int64
	DependencyStatus string
	// Nodes holds the finding first, then the ancestors by depth and node id.
	// Deleted intents are included and keep their State.
	Nodes []LineageNode
	// Truncated is true when a depth or node bound cut at least one ancestor.
	Truncated bool
	// ProducingIntentIDs are the intents with a yields edge to the finding.
	ProducingIntentIDs []int64
	// FollowupIntentIDs are intents derived from the finding. They are
	// descendants, so they are never in Nodes or Steps.
	FollowupIntentIDs []int64
	// ProvedGoalNodeIDs are the goals the finding proves.
	ProvedGoalNodeIDs []int64
	// AnchorActivityID is the activity row that marks when the finding was
	// recorded; 0 when AnchorMethod is AnchorNone.
	AnchorActivityID int64
	AnchorMethod     string
	// Steps holds the tool rows of every intent in Nodes, in activity id order.
	Steps []LineageStep
}

// Resolve computes the lineage of every finding, in the order of findings.
// It reads only its arguments and does no database access. nodes, edges and
// acts are one exploration's snapshot; an edge whose endpoint is not in nodes
// is an error. A finding whose node is missing from nodes gets
// DependencyNodeMissing rather than an error.
// ErrEdgeOutsideExploration is returned by Resolve when an edge joins a node that is not in the exploration.
var ErrEdgeOutsideExploration = errors.New("lineage: edge outside the exploration")

func Resolve(findings []db.DBFinding, nodes []db.Node, edges []db.Edge, acts []db.Activity) ([]Lineage, error) {
	g, err := newLineageGraph(nodes, edges, acts)
	if err != nil {
		return nil, err
	}
	plans := make([]findingPlan, 0, len(findings))
	byProducer := make(map[int64][]db.DBFinding)
	for _, f := range findings {
		p := g.plan(f)
		plans = append(plans, p)
		for _, in := range p.producers {
			byProducer[in] = append(byProducer[in], f)
		}
	}
	for in := range byProducer {
		fs := byProducer[in]
		sort.Slice(fs, func(i, j int) bool { return fs[i].ID < fs[j].ID })
	}
	out := make([]Lineage, 0, len(plans))
	for _, p := range plans {
		out = append(out, g.resolveOne(p, byProducer))
	}
	return out, nil
}

// lineageGraph indexes one exploration snapshot for the lineage rules.
type lineageGraph struct {
	nodes map[int64]db.Node
	// incoming and outgoing index the edges by To and From. incoming lists are
	// sorted by (From, Rel) so that the walk is deterministic.
	incoming map[int64][]db.Edge
	outgoing map[int64][]db.Edge
	// intentActs holds the activity rows of each intent, in id order.
	intentActs map[int64][]db.Activity
	// reportCalls holds the ids of the valid report_finding tool uses of each
	// intent, in id order.
	reportCalls map[int64][]int64
	// pairs maps a tool row to its partner: a tool_result to the tool_use it
	// answers, and a tool_use to the first result that answers it.
	pairs map[int64]int64
}

func newLineageGraph(nodes []db.Node, edges []db.Edge, acts []db.Activity) (*lineageGraph, error) {
	g := &lineageGraph{
		nodes:       make(map[int64]db.Node, len(nodes)),
		incoming:    make(map[int64][]db.Edge),
		outgoing:    make(map[int64][]db.Edge),
		intentActs:  make(map[int64][]db.Activity),
		reportCalls: make(map[int64][]int64),
		pairs:       make(map[int64]int64),
	}
	for _, n := range nodes {
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		if _, ok := g.nodes[e.From]; !ok {
			return nil, fmt.Errorf("%w: %s edge from node %d: source is not in the exploration", ErrEdgeOutsideExploration, e.Rel, e.From)
		}
		if _, ok := g.nodes[e.To]; !ok {
			return nil, fmt.Errorf("%w: %s edge to node %d: target is not in the exploration", ErrEdgeOutsideExploration, e.Rel, e.To)
		}
		g.incoming[e.To] = append(g.incoming[e.To], e)
		g.outgoing[e.From] = append(g.outgoing[e.From], e)
	}
	for _, list := range g.incoming {
		sort.Slice(list, func(i, j int) bool {
			if list[i].From != list[j].From {
				return list[i].From < list[j].From
			}
			return list[i].Rel < list[j].Rel
		})
	}

	sorted := append([]db.Activity(nil), acts...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	for _, a := range sorted {
		if a.NodeID == nil {
			continue
		}
		g.intentActs[*a.NodeID] = append(g.intentActs[*a.NodeID], a)
		if a.Kind == activityToolUse && a.Tool == toolReportFinding && !a.IsError {
			g.reportCalls[*a.NodeID] = append(g.reportCalls[*a.NodeID], a.ID)
		}
	}
	for _, rows := range g.intentActs {
		g.pairTools(rows)
	}
	return g, nil
}

// pairTools pairs each tool_result with the latest preceding tool_use that has
// the same tool_use_id on the same intent. rows are in id order.
func (g *lineageGraph) pairTools(rows []db.Activity) {
	latestUse := make(map[string]int64)
	for _, a := range rows {
		if a.ToolUseID == "" {
			continue
		}
		switch a.Kind {
		case activityToolUse:
			latestUse[a.ToolUseID] = a.ID
		case activityToolResult:
			use, ok := latestUse[a.ToolUseID]
			if !ok {
				continue
			}
			g.pairs[a.ID] = use
			if _, paired := g.pairs[use]; !paired {
				g.pairs[use] = a.ID
			}
		}
	}
}

// findingPlan is what the walk needs for one finding before anchors are resolved.
type findingPlan struct {
	finding db.DBFinding
	// root is true when the finding's node is in the exploration.
	root      bool
	producers []int64 // sorted
	followups []int64 // sorted
	goals     []int64 // sorted
}

func (g *lineageGraph) plan(f db.DBFinding) findingPlan {
	p := findingPlan{finding: f}
	if f.NodeID == nil {
		return p
	}
	id := *f.NodeID
	if _, ok := g.nodes[id]; !ok {
		return p
	}
	p.root = true
	for _, e := range g.outgoing[id] {
		switch {
		case e.Rel == db.RelDerivedFrom && g.nodes[e.To].Kind == db.KindIntent:
			p.followups = append(p.followups, e.To)
		case e.Rel == db.RelProves && g.nodes[e.To].Kind == db.KindGoal:
			p.goals = append(p.goals, e.To)
		}
	}
	followup := idSet(p.followups)
	for _, e := range g.incoming[id] {
		if e.Rel == db.RelYields && g.nodes[e.From].Kind == db.KindIntent && !followup[e.From] {
			p.producers = append(p.producers, e.From)
		}
	}
	sortIDs(p.producers)
	sortIDs(p.followups)
	sortIDs(p.goals)
	return p
}

func (g *lineageGraph) resolveOne(p findingPlan, byProducer map[int64][]db.DBFinding) Lineage {
	l := Lineage{
		FindingID:          p.finding.ID,
		ProducingIntentIDs: p.producers,
		FollowupIntentIDs:  p.followups,
		ProvedGoalNodeIDs:  p.goals,
		AnchorMethod:       AnchorNone,
	}
	if p.finding.NodeID == nil {
		l.DependencyStatus = DependencyNoNode
		return l
	}
	if !p.root {
		l.DependencyStatus = DependencyNodeMissing
		return l
	}

	producing := idSet(p.producers)
	l.Nodes, l.Truncated = g.walk(*p.finding.NodeID, idSet(p.followups), producing)
	l.AnchorActivityID, l.AnchorMethod = g.anchor(p.finding, p.producers, byProducer)
	l.Steps = g.steps(l.Nodes, l.AnchorActivityID)

	switch {
	case len(p.producers) == 0:
		l.DependencyStatus = DependencyNoProducingIntent
	case len(l.Steps) == 0:
		l.DependencyStatus = DependencyNoSteps
	default:
		l.DependencyStatus = DependencyOK
	}
	return l
}

// walk runs the bounded backward walk from root. It follows yields and
// derived_from edges, and spawns edges that end at an intent. Covers and proves
// are never followed. Nodes in excluded (follow-up intents) are never entered.
// A node is reached by the shortest path; among equal paths the edge whose To
// (the node one hop closer to root) has the lowest id, then the lowest relation
// name, is recorded. Each node is visited once, so cycles terminate.
func (g *lineageGraph) walk(root int64, excluded map[int64]bool, producing map[int64]bool) ([]LineageNode, bool) {
	type reach struct {
		depth int
		via   db.Edge // via.From is the reached node, via.To the node the walk came from
	}
	reached := map[int64]reach{root: {}}
	truncated := false

	level := []int64{root}
expand:
	for depth := 0; len(level) > 0; depth++ {
		var next []int64
		for _, y := range level {
			for _, e := range g.incoming[y] {
				if !g.followed(e) {
					continue
				}
				x := e.From
				if _, seen := reached[x]; seen || excluded[x] {
					continue
				}
				if depth+1 > LineageMaxDepth {
					truncated = true
					continue
				}
				if len(reached) >= LineageMaxNodes {
					truncated = true
					break expand
				}
				reached[x] = reach{depth: depth + 1, via: e}
				next = append(next, x)
			}
		}
		sortIDs(next)
		level = next
	}

	nodes := make([]LineageNode, 0, len(reached))
	for id, r := range reached {
		n := g.nodes[id]
		ln := LineageNode{NodeID: id, Kind: n.Kind, State: n.State, Depth: r.depth, Role: RoleFinding}
		if id != root {
			ln.Role = lineageRole(n, producing[id])
			ln.ViaRel = r.via.Rel
			ln.FromNodeID = r.via.To
		}
		nodes = append(nodes, ln)
	}
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Depth != nodes[j].Depth {
			return nodes[i].Depth < nodes[j].Depth
		}
		return nodes[i].NodeID < nodes[j].NodeID
	})
	return nodes, truncated
}

// followed reports whether the walk crosses e from its To node back to its From node.
func (g *lineageGraph) followed(e db.Edge) bool {
	switch e.Rel {
	case db.RelYields, db.RelDerivedFrom:
		return true
	case db.RelSpawns:
		// Legacy graphs only: begin --spawns--> intent.
		return g.nodes[e.To].Kind == db.KindIntent
	}
	return false
}

func lineageRole(n db.Node, producing bool) string {
	switch {
	case producing:
		return RoleProducingIntent
	case n.Kind == db.KindIntent:
		return RoleAncestorIntent
	case n.Kind == db.KindFact:
		return RoleAncestorFact
	default:
		return RoleAncestorOther
	}
}

// anchor finds the activity row that marks when the finding was recorded.
// The first producing intent whose report_finding calls match its findings one
// to one gives the anchor by id order. Otherwise the highest activity id of a
// producing intent created at or before the finding is used.
func (g *lineageGraph) anchor(f db.DBFinding, producers []int64, byProducer map[int64][]db.DBFinding) (int64, string) {
	for _, in := range producers {
		fs := byProducer[in]
		calls := g.reportCalls[in]
		if len(fs) != len(calls) {
			continue
		}
		for i, other := range fs {
			if other.ID == f.ID {
				return calls[i], AnchorReportFindingCall
			}
		}
	}
	var best int64
	for _, in := range producers {
		for _, a := range g.intentActs[in] {
			if !a.CreatedAt.After(f.CreatedAt) && a.ID > best {
				best = a.ID
			}
		}
	}
	if best == 0 {
		return 0, AnchorNone
	}
	return best, AnchorTimestampFallback
}

// steps collects the tool rows of every intent in nodes, in activity id order.
// Rows of a producing intent are before or after the anchor by id. Rows of
// other intents are before. Without an anchor, producing rows are unknown.
func (g *lineageGraph) steps(nodes []LineageNode, anchor int64) []LineageStep {
	var steps []LineageStep
	for _, n := range nodes {
		if n.Kind != db.KindIntent {
			continue
		}
		for _, a := range g.intentActs[n.NodeID] {
			if a.Kind != activityToolUse && a.Kind != activityToolResult {
				continue
			}
			phase := PhaseBefore
			if n.Role == RoleProducingIntent {
				phase = phaseOf(a.ID, anchor)
			}
			steps = append(steps, LineageStep{
				Activity:         a,
				IntentNodeID:     n.NodeID,
				Depth:            n.Depth,
				Role:             n.Role,
				Phase:            phase,
				PairedActivityID: g.pairs[a.ID],
			})
		}
	}
	sort.Slice(steps, func(i, j int) bool { return steps[i].Activity.ID < steps[j].Activity.ID })
	return steps
}

func phaseOf(activityID, anchor int64) string {
	switch {
	case anchor == 0:
		return PhaseUnknown
	case activityID <= anchor:
		return PhaseBefore
	default:
		return PhaseAfter
	}
}

func idSet(ids []int64) map[int64]bool {
	set := make(map[int64]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	return set
}

func sortIDs(ids []int64) {
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
}
