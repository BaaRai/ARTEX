package report

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
)

var lineageT0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// lineageFixture is a synthetic exploration: its nodes, edges, activity rows and findings.
type lineageFixture struct {
	nodes    []db.Node
	edges    []db.Edge
	acts     []db.Activity
	findings []db.DBFinding
}

func (x *lineageFixture) node(id int64, kind, state string) {
	x.nodes = append(x.nodes, db.Node{ID: id, Kind: kind, State: state, CreatedAt: lineageT0})
}

// edge adds an exploration edge from src to dst.
func (x *lineageFixture) edge(src, dst int64, rel string) {
	x.edges = append(x.edges, db.Edge{From: src, To: dst, Rel: rel})
}

func (x *lineageFixture) finding(id, nodeID int64, created time.Time) {
	x.findings = append(x.findings, db.DBFinding{ID: id, NodeID: &nodeID, CreatedAt: created})
}

// act adds an activity row attributed to an intent node.
func (x *lineageFixture) act(id, intent int64, kind, tool, toolUseID string, isError bool, created time.Time) {
	nodeID := intent
	x.acts = append(x.acts, db.Activity{
		ID: id, NodeID: &nodeID, Kind: kind, Tool: tool, ToolUseID: toolUseID,
		IsError: isError, CreatedAt: created,
	})
}

// resolve runs Resolve on the fixture and returns the lineage of one finding.
func (x *lineageFixture) resolve(t *testing.T, findingID int64) Lineage {
	t.Helper()
	all, err := Resolve(x.findings, x.nodes, x.edges, x.acts)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	for _, l := range all {
		if l.FindingID == findingID {
			return l
		}
	}
	t.Fatalf("Resolve returned no lineage for finding %d (got %d results)", findingID, len(all))
	return Lineage{}
}

// chainFixture builds finding 1 <- 2 <- 3 <- ... <- length+1. Odd ancestors are
// intents that yield their parent, even ancestors are facts derived from their parent.
func chainFixture(length int) *lineageFixture {
	x := &lineageFixture{}
	x.node(1, db.KindFinding, "confirmed")
	prev := int64(1)
	for i := 1; i <= length; i++ {
		id := int64(i + 1)
		if i%2 == 1 {
			x.node(id, db.KindIntent, "done")
			x.edge(id, prev, db.RelYields)
		} else {
			x.node(id, db.KindFact, "confirmed")
			x.edge(id, prev, db.RelDerivedFrom)
		}
		prev = id
	}
	x.finding(1, 1, lineageT0)
	return x
}

// fanInFixture builds finding 1 <- intent 2 <- facts 1000..(1000+facts-1).
func fanInFixture(facts int) *lineageFixture {
	x := &lineageFixture{}
	x.node(1, db.KindFinding, "confirmed")
	x.node(2, db.KindIntent, "done")
	x.edge(2, 1, db.RelYields)
	for i := 0; i < facts; i++ {
		id := int64(1000 + i)
		x.node(id, db.KindFact, "confirmed")
		x.edge(id, 2, db.RelDerivedFrom)
	}
	x.finding(1, 1, lineageT0)
	return x
}

func nodeIDsOf(nodes []LineageNode) []int64 {
	ids := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.NodeID)
	}
	return ids
}

func hasNode(l Lineage, id int64) bool {
	for _, n := range l.Nodes {
		if n.NodeID == id {
			return true
		}
	}
	return false
}

func maxDepth(l Lineage) int {
	m := 0
	for _, n := range l.Nodes {
		if n.Depth > m {
			m = n.Depth
		}
	}
	return m
}

// sameIDs compares two id lists, treating nil and empty as equal.
func sameIDs(a, b []int64) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func stepIDs(steps []LineageStep) []int64 {
	ids := make([]int64, 0, len(steps))
	for _, s := range steps {
		ids = append(ids, s.Activity.ID)
	}
	return ids
}

func stepPhases(steps []LineageStep) map[int64]string {
	phases := make(map[int64]string, len(steps))
	for _, s := range steps {
		phases[s.Activity.ID] = s.Phase
	}
	return phases
}

func TestResolveWalksYieldsAndDerivedFromBackwards(t *testing.T) {
	x := &lineageFixture{}
	x.node(100, db.KindFinding, "confirmed")
	x.node(101, db.KindIntent, "done")
	x.node(102, db.KindFact, "confirmed")
	x.node(103, db.KindIntent, "done")
	x.node(104, db.KindFact, db.StateOrigin)
	x.edge(101, 100, db.RelYields)
	x.edge(102, 101, db.RelDerivedFrom)
	x.edge(103, 102, db.RelYields)
	x.edge(104, 103, db.RelDerivedFrom)
	x.finding(1, 100, lineageT0)

	l := x.resolve(t, 1)
	want := []LineageNode{
		{NodeID: 100, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 101, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 100},
		{NodeID: 102, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 101},
		{NodeID: 103, Kind: db.KindIntent, State: "done", Depth: 3, Role: RoleAncestorIntent, ViaRel: db.RelYields, FromNodeID: 102},
		{NodeID: 104, Kind: db.KindFact, State: db.StateOrigin, Depth: 4, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 103},
	}
	if !reflect.DeepEqual(l.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", l.Nodes, want)
	}
	if l.Truncated {
		t.Error("Truncated = true, want false")
	}
	if !sameIDs(l.ProducingIntentIDs, []int64{101}) {
		t.Errorf("ProducingIntentIDs = %v, want [101]", l.ProducingIntentIDs)
	}
	if l.DependencyStatus != DependencyNoSteps {
		t.Errorf("DependencyStatus = %q, want %q (no activity rows)", l.DependencyStatus, DependencyNoSteps)
	}
}

func TestResolveUsesShortestPath(t *testing.T) {
	x := &lineageFixture{}
	x.node(300, db.KindFinding, "confirmed")
	x.node(301, db.KindIntent, "done")
	x.node(302, db.KindFact, "confirmed")
	x.node(303, db.KindIntent, "done")
	x.node(305, db.KindFact, db.StateOrigin)
	x.edge(301, 300, db.RelYields)
	x.edge(302, 301, db.RelDerivedFrom)
	x.edge(303, 302, db.RelYields)
	// 305 is an ancestor of 301 directly (depth 2) and of 303 (depth 4 via 303).
	x.edge(305, 301, db.RelDerivedFrom)
	x.edge(305, 303, db.RelDerivedFrom)
	x.finding(1, 300, lineageT0)

	l := x.resolve(t, 1)
	want := []LineageNode{
		{NodeID: 300, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 301, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 300},
		{NodeID: 302, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 301},
		{NodeID: 305, Kind: db.KindFact, State: db.StateOrigin, Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 301},
		{NodeID: 303, Kind: db.KindIntent, State: "done", Depth: 3, Role: RoleAncestorIntent, ViaRel: db.RelYields, FromNodeID: 302},
	}
	if !reflect.DeepEqual(l.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", l.Nodes, want)
	}
}

func TestResolveBreaksTiesDeterministically(t *testing.T) {
	build := func(reverse bool) *lineageFixture {
		x := &lineageFixture{}
		x.node(310, db.KindFinding, "confirmed")
		x.node(311, db.KindIntent, "done")
		x.node(312, db.KindIntent, "done")
		x.node(313, db.KindFact, "confirmed")
		x.node(314, db.KindFact, "confirmed")
		x.edge(311, 310, db.RelYields)
		x.edge(312, 310, db.RelYields)
		// 313 has two equally short routes (via 311 and via 312): the lower id wins.
		x.edge(313, 311, db.RelDerivedFrom)
		x.edge(313, 312, db.RelDerivedFrom)
		// 314 reaches 311 over two relations: the lower relation name wins.
		x.edge(314, 311, db.RelSpawns)
		x.edge(314, 311, db.RelDerivedFrom)
		if reverse {
			for i, j := 0, len(x.edges)-1; i < j; i, j = i+1, j-1 {
				x.edges[i], x.edges[j] = x.edges[j], x.edges[i]
			}
		}
		x.finding(1, 310, lineageT0)
		return x
	}

	forward := build(false).resolve(t, 1)
	want := []LineageNode{
		{NodeID: 310, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 311, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 310},
		{NodeID: 312, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 310},
		{NodeID: 313, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 311},
		{NodeID: 314, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 311},
	}
	if !reflect.DeepEqual(forward.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", forward.Nodes, want)
	}

	reversed := build(true).resolve(t, 1)
	if !reflect.DeepEqual(reversed.Nodes, forward.Nodes) {
		t.Errorf("edge order changed the result:\nreversed %+v\nforward  %+v", reversed.Nodes, forward.Nodes)
	}
}

func TestResolveCycleTerminatesAndVisitsEachNodeOnce(t *testing.T) {
	x := &lineageFixture{}
	x.node(320, db.KindFinding, "confirmed")
	x.node(321, db.KindIntent, "done")
	x.node(322, db.KindFact, "confirmed")
	x.node(323, db.KindIntent, "done")
	x.node(324, db.KindFact, "confirmed")
	x.edge(321, 320, db.RelYields)
	x.edge(322, 321, db.RelDerivedFrom)
	x.edge(323, 322, db.RelYields)
	// 322 and 323 are ancestors of each other.
	x.edge(322, 323, db.RelDerivedFrom)
	x.edge(324, 323, db.RelDerivedFrom)
	x.finding(1, 320, lineageT0)

	l := x.resolve(t, 1)
	got := nodeIDsOf(l.Nodes)
	want := []int64{320, 321, 322, 323, 324}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("node ids = %v, want %v", got, want)
	}
	if l.Truncated {
		t.Error("Truncated = true, want false for a cycle")
	}
}

func TestResolveDepthBound(t *testing.T) {
	cases := []struct {
		name          string
		length        int
		wantTruncated bool
	}{
		{name: "at the depth limit", length: LineageMaxDepth, wantTruncated: false},
		{name: "one past the depth limit", length: LineageMaxDepth + 1, wantTruncated: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := chainFixture(c.length).resolve(t, 1)
			if l.Truncated != c.wantTruncated {
				t.Errorf("Truncated = %v, want %v", l.Truncated, c.wantTruncated)
			}
			if got := maxDepth(l); got != min(c.length, LineageMaxDepth) {
				t.Errorf("max depth = %d, want %d", got, min(c.length, LineageMaxDepth))
			}
			if hasNode(l, int64(LineageMaxDepth+2)) {
				t.Errorf("node at depth %d was walked past the limit", LineageMaxDepth+1)
			}
		})
	}
}

func TestResolveNodeBound(t *testing.T) {
	// Finding, producing intent and the facts: 2 + facts nodes in total.
	cases := []struct {
		name          string
		facts         int
		wantTruncated bool
	}{
		{name: "exactly at the node limit", facts: LineageMaxNodes - 2, wantTruncated: false},
		{name: "one node past the limit", facts: LineageMaxNodes - 1, wantTruncated: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := fanInFixture(c.facts).resolve(t, 1)
			if len(l.Nodes) != min(c.facts+2, LineageMaxNodes) {
				t.Errorf("len(Nodes) = %d, want %d", len(l.Nodes), min(c.facts+2, LineageMaxNodes))
			}
			if l.Truncated != c.wantTruncated {
				t.Errorf("Truncated = %v, want %v", l.Truncated, c.wantTruncated)
			}
			// The walk takes candidates in ascending id order, so the lowest ids are kept.
			if !hasNode(l, 1000+int64(LineageMaxNodes-3)) {
				t.Errorf("last kept fact missing from Nodes")
			}
			if hasNode(l, 1000+int64(LineageMaxNodes-2)) {
				t.Errorf("fact past the node limit was kept")
			}
		})
	}
}

func TestResolveIgnoresCoversAndProvesAndFollowsLegacySpawnsIntoIntents(t *testing.T) {
	x := &lineageFixture{}
	x.node(600, db.KindFinding, "confirmed")
	x.node(601, db.KindIntent, "done")
	x.node(602, db.KindFact, "confirmed")
	x.node(603, db.KindDigest, "active")
	x.node(604, db.KindFact, "confirmed")
	x.node(605, db.KindGoal, "open")
	x.node(607, db.KindBegin, "open")
	x.node(608, db.KindFact, db.StateOrigin)
	x.node(609, db.KindFact, "confirmed")
	x.edge(601, 600, db.RelYields)
	x.edge(602, 601, db.RelDerivedFrom)
	x.edge(603, 602, db.RelCovers) // digest folds a member
	x.edge(603, 600, db.RelCovers) // digest folds the finding
	x.edge(604, 605, db.RelProves)
	x.edge(600, 605, db.RelProves)
	x.edge(607, 601, db.RelSpawns) // legacy begin spawns an intent: followed
	x.edge(608, 605, db.RelSpawns) // spawns into a goal: not followed
	x.edge(609, 602, db.RelSpawns) // spawns into a fact: not followed
	x.finding(1, 600, lineageT0)

	l := x.resolve(t, 1)
	want := []LineageNode{
		{NodeID: 600, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 601, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 600},
		{NodeID: 602, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 601},
		{NodeID: 607, Kind: db.KindBegin, State: "open", Depth: 2, Role: RoleAncestorOther, ViaRel: db.RelSpawns, FromNodeID: 601},
	}
	if !reflect.DeepEqual(l.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", l.Nodes, want)
	}
	for _, id := range []int64{603, 604, 605, 608, 609} {
		if hasNode(l, id) {
			t.Errorf("node %d must not be in the lineage", id)
		}
	}
	if !sameIDs(l.ProvedGoalNodeIDs, []int64{605}) {
		t.Errorf("ProvedGoalNodeIDs = %v, want [605]", l.ProvedGoalNodeIDs)
	}
}

func TestResolveKeepsDeletedIntentsFlagged(t *testing.T) {
	x := &lineageFixture{}
	x.node(700, db.KindFinding, "confirmed")
	x.node(701, db.KindIntent, db.StateIntentDeleted)
	x.node(702, db.KindFact, "confirmed")
	x.node(703, db.KindIntent, db.StateIntentDeleted)
	x.node(704, db.KindFact, db.StateOrigin)
	x.edge(701, 700, db.RelYields)
	x.edge(702, 701, db.RelDerivedFrom)
	x.edge(703, 702, db.RelYields)
	x.edge(704, 703, db.RelDerivedFrom)
	x.finding(1, 700, lineageT0)
	x.act(2001, 703, "tool_use", "bash", "u1", false, lineageT0.Add(-time.Hour))
	x.act(2002, 703, "tool_result", "bash", "u1", false, lineageT0.Add(-time.Hour))

	l := x.resolve(t, 1)
	want := []LineageNode{
		{NodeID: 700, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 701, Kind: db.KindIntent, State: db.StateIntentDeleted, Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 700},
		{NodeID: 702, Kind: db.KindFact, State: "confirmed", Depth: 2, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 701},
		{NodeID: 703, Kind: db.KindIntent, State: db.StateIntentDeleted, Depth: 3, Role: RoleAncestorIntent, ViaRel: db.RelYields, FromNodeID: 702},
		{NodeID: 704, Kind: db.KindFact, State: db.StateOrigin, Depth: 4, Role: RoleAncestorFact, ViaRel: db.RelDerivedFrom, FromNodeID: 703},
	}
	if !reflect.DeepEqual(l.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", l.Nodes, want)
	}
	if l.DependencyStatus != DependencyOK {
		t.Errorf("DependencyStatus = %q, want %q", l.DependencyStatus, DependencyOK)
	}
	if got := stepIDs(l.Steps); !reflect.DeepEqual(got, []int64{2001, 2002}) {
		t.Fatalf("step ids = %v, want [2001 2002]", got)
	}
	for _, s := range l.Steps {
		if s.IntentNodeID != 703 || s.Phase != PhaseBefore || s.Role != RoleAncestorIntent {
			t.Errorf("step %d: intent %d phase %q role %q, want intent 703, before, ancestor_intent",
				s.Activity.ID, s.IntentNodeID, s.Phase, s.Role)
		}
	}
}

func TestResolveKeepsFollowupIntentsOutOfLineage(t *testing.T) {
	x := &lineageFixture{}
	x.node(800, db.KindFinding, "confirmed")
	x.node(801, db.KindIntent, "done")
	x.node(802, db.KindIntent, "open")
	x.node(803, db.KindFact, "confirmed")
	x.edge(801, 800, db.RelYields)
	x.edge(800, 802, db.RelDerivedFrom) // follow-up work: a descendant of the finding
	x.edge(803, 802, db.RelDerivedFrom) // a fact produced by the follow-up
	x.finding(1, 800, lineageT0)
	x.act(3000, 801, "tool_use", "bash", "u1", false, lineageT0.Add(-time.Hour))
	x.act(3001, 801, "tool_result", "bash", "u1", false, lineageT0.Add(-time.Hour))
	x.act(3002, 802, "tool_use", "bash", "u2", false, lineageT0.Add(-time.Hour))

	l := x.resolve(t, 1)
	want := []LineageNode{
		{NodeID: 800, Kind: db.KindFinding, State: "confirmed", Depth: 0, Role: RoleFinding},
		{NodeID: 801, Kind: db.KindIntent, State: "done", Depth: 1, Role: RoleProducingIntent, ViaRel: db.RelYields, FromNodeID: 800},
	}
	if !reflect.DeepEqual(l.Nodes, want) {
		t.Errorf("Nodes = %+v\nwant %+v", l.Nodes, want)
	}
	if !sameIDs(l.FollowupIntentIDs, []int64{802}) {
		t.Errorf("FollowupIntentIDs = %v, want [802]", l.FollowupIntentIDs)
	}
	if !sameIDs(l.ProducingIntentIDs, []int64{801}) {
		t.Errorf("ProducingIntentIDs = %v, want [801]", l.ProducingIntentIDs)
	}
	if got := stepIDs(l.Steps); !reflect.DeepEqual(got, []int64{3000, 3001}) {
		t.Errorf("step ids = %v, want [3000 3001]: the follow-up intent must have no steps", got)
	}
}

func TestResolveAnchorUsesReportFindingCallsInIDOrder(t *testing.T) {
	x := &lineageFixture{}
	x.node(900, db.KindFinding, "confirmed")
	x.node(901, db.KindFinding, "confirmed")
	x.node(950, db.KindIntent, "done")
	x.edge(950, 900, db.RelYields)
	x.edge(950, 901, db.RelYields)
	// Findings are paired with calls by id. Creation times are in the other order on purpose.
	x.finding(910, 900, lineageT0.Add(2*time.Hour))
	x.finding(920, 901, lineageT0.Add(time.Hour))
	x.act(1000, 950, "tool_use", "bash", "u1", false, lineageT0)
	x.act(1001, 950, "tool_use", "report_finding", "u2", false, lineageT0.Add(time.Hour))
	x.act(1002, 950, "tool_result", "report_finding", "u2", false, lineageT0.Add(time.Hour))
	x.act(1003, 950, "tool_use", "report_finding", "u3", true, lineageT0.Add(time.Hour))
	x.act(1004, 950, "tool_use", "report_finding", "u4", false, lineageT0.Add(2*time.Hour))
	x.act(1005, 950, "tool_result", "report_finding", "u4", false, lineageT0.Add(2*time.Hour))
	x.act(1006, 950, "", "", "", false, lineageT0) // NULL kind: not a step

	first := x.resolve(t, 910)
	if first.AnchorActivityID != 1001 || first.AnchorMethod != AnchorReportFindingCall {
		t.Errorf("finding 910 anchor = %d %q, want 1001 %q",
			first.AnchorActivityID, first.AnchorMethod, AnchorReportFindingCall)
	}
	second := x.resolve(t, 920)
	if second.AnchorActivityID != 1004 || second.AnchorMethod != AnchorReportFindingCall {
		t.Errorf("finding 920 anchor = %d %q, want 1004 %q",
			second.AnchorActivityID, second.AnchorMethod, AnchorReportFindingCall)
	}

	if got := stepIDs(first.Steps); !reflect.DeepEqual(got, []int64{1000, 1001, 1002, 1003, 1004, 1005}) {
		t.Fatalf("step ids = %v, want the six tool rows of the intent", got)
	}
	wantFirst := map[int64]string{1000: PhaseBefore, 1001: PhaseBefore, 1002: PhaseAfter, 1003: PhaseAfter, 1004: PhaseAfter, 1005: PhaseAfter}
	if got := stepPhases(first.Steps); !reflect.DeepEqual(got, wantFirst) {
		t.Errorf("phases for finding 910 = %v, want %v", got, wantFirst)
	}
	wantSecond := map[int64]string{1000: PhaseBefore, 1001: PhaseBefore, 1002: PhaseBefore, 1003: PhaseBefore, 1004: PhaseBefore, 1005: PhaseAfter}
	if got := stepPhases(second.Steps); !reflect.DeepEqual(got, wantSecond) {
		t.Errorf("phases for finding 920 = %v, want %v", got, wantSecond)
	}
	for _, s := range first.Steps {
		if s.IntentNodeID != 950 || s.Role != RoleProducingIntent || s.Depth != 1 {
			t.Errorf("step %d: intent %d role %q depth %d, want 950 producing_intent 1",
				s.Activity.ID, s.IntentNodeID, s.Role, s.Depth)
		}
	}
}

func TestResolveAnchorFallsBackToTimestampWhenCallsDoNotMatch(t *testing.T) {
	x := &lineageFixture{}
	x.node(960, db.KindIntent, "done")
	x.node(970, db.KindFinding, "confirmed")
	x.node(971, db.KindFinding, "confirmed")
	x.edge(960, 970, db.RelYields)
	x.edge(960, 971, db.RelYields)
	x.finding(1010, 970, lineageT0.Add(time.Hour))
	x.finding(1011, 971, lineageT0.Add(3*time.Hour))
	x.act(2100, 960, "tool_use", "bash", "u1", false, lineageT0)
	x.act(2101, 960, "tool_use", "report_finding", "u2", false, lineageT0.Add(2*time.Hour))
	x.act(2102, 960, "tool_result", "report_finding", "u2", false, lineageT0.Add(2*time.Hour))
	x.act(2103, 960, "tool_use", "bash", "u3", false, lineageT0.Add(4*time.Hour))

	// Two findings but one report call: the counts differ, so the timestamp rule applies.
	early := x.resolve(t, 1010)
	if early.AnchorActivityID != 2100 || early.AnchorMethod != AnchorTimestampFallback {
		t.Errorf("finding 1010 anchor = %d %q, want 2100 %q",
			early.AnchorActivityID, early.AnchorMethod, AnchorTimestampFallback)
	}
	late := x.resolve(t, 1011)
	if late.AnchorActivityID != 2102 || late.AnchorMethod != AnchorTimestampFallback {
		t.Errorf("finding 1011 anchor = %d %q, want 2102 %q",
			late.AnchorActivityID, late.AnchorMethod, AnchorTimestampFallback)
	}
	wantLate := map[int64]string{2100: PhaseBefore, 2101: PhaseBefore, 2102: PhaseBefore, 2103: PhaseAfter}
	if got := stepPhases(late.Steps); !reflect.DeepEqual(got, wantLate) {
		t.Errorf("phases for finding 1011 = %v, want %v", got, wantLate)
	}
}

func TestResolveAnchorNoneLeavesProducingStepsUnknown(t *testing.T) {
	x := &lineageFixture{}
	x.node(980, db.KindFinding, "confirmed")
	x.node(981, db.KindIntent, "done")
	x.node(982, db.KindFinding, "confirmed")
	x.node(983, db.KindFact, "confirmed")
	x.node(984, db.KindIntent, "done")
	x.edge(981, 980, db.RelYields)
	x.edge(983, 981, db.RelDerivedFrom)
	x.edge(984, 983, db.RelYields)
	// Finding 1020 is produced by 981, whose only rows are created after the finding.
	x.finding(1020, 980, lineageT0)
	// Finding 1021 has no producing intent at all.
	x.finding(1021, 982, lineageT0)
	x.act(3000, 981, "tool_use", "bash", "u1", false, lineageT0.Add(5*time.Hour))
	x.act(3001, 984, "tool_use", "bash", "u2", false, lineageT0.Add(5*time.Hour))

	l := x.resolve(t, 1020)
	if l.AnchorActivityID != 0 || l.AnchorMethod != AnchorNone {
		t.Errorf("anchor = %d %q, want 0 %q", l.AnchorActivityID, l.AnchorMethod, AnchorNone)
	}
	wantPhases := map[int64]string{3000: PhaseUnknown, 3001: PhaseBefore}
	if got := stepPhases(l.Steps); !reflect.DeepEqual(got, wantPhases) {
		t.Errorf("phases = %v, want %v", got, wantPhases)
	}

	orphan := x.resolve(t, 1021)
	if orphan.AnchorMethod != AnchorNone || len(orphan.Steps) != 0 {
		t.Errorf("finding without producer: anchor %q, %d steps; want %q and no steps",
			orphan.AnchorMethod, len(orphan.Steps), AnchorNone)
	}
	if orphan.DependencyStatus != DependencyNoProducingIntent {
		t.Errorf("DependencyStatus = %q, want %q", orphan.DependencyStatus, DependencyNoProducingIntent)
	}
}

func TestResolveStepPairing(t *testing.T) {
	x := &lineageFixture{}
	x.node(1031, db.KindFinding, "confirmed")
	x.node(990, db.KindIntent, "done")
	x.node(991, db.KindIntent, "done")
	x.node(992, db.KindFact, "confirmed")
	x.edge(990, 1031, db.RelYields)
	x.edge(992, 990, db.RelDerivedFrom)
	x.edge(991, 992, db.RelYields)
	x.finding(1, 1031, lineageT0)
	x.act(4000, 990, "tool_use", "bash", "u1", false, lineageT0)
	x.act(4001, 990, "tool_use", "bash", "u1", false, lineageT0)
	x.act(4002, 990, "tool_result", "bash", "u1", false, lineageT0)
	x.act(4003, 990, "tool_result", "bash", "u9", false, lineageT0)
	x.act(4004, 990, "tool_result", "bash", "", false, lineageT0)
	x.act(4007, 990, "", "", "u1", false, lineageT0) // NULL kind: neither a step nor a pair
	x.act(4005, 991, "tool_use", "bash", "u1", false, lineageT0)
	x.act(4006, 991, "tool_result", "bash", "u1", false, lineageT0)

	l := x.resolve(t, 1)
	if got := stepIDs(l.Steps); !reflect.DeepEqual(got, []int64{4000, 4001, 4002, 4003, 4004, 4005, 4006}) {
		t.Fatalf("step ids = %v", got)
	}
	wantPairs := map[int64]int64{4000: 0, 4001: 4002, 4002: 4001, 4003: 0, 4004: 0, 4005: 4006, 4006: 4005}
	gotPairs := make(map[int64]int64, len(l.Steps))
	for _, s := range l.Steps {
		gotPairs[s.Activity.ID] = s.PairedActivityID
	}
	if !reflect.DeepEqual(gotPairs, wantPairs) {
		t.Errorf("paired ids = %v, want %v", gotPairs, wantPairs)
	}
	for _, s := range l.Steps {
		wantIntent := int64(990)
		if s.Activity.ID >= 4005 {
			wantIntent = 991
		}
		if s.IntentNodeID != wantIntent {
			t.Errorf("step %d intent = %d, want %d", s.Activity.ID, s.IntentNodeID, wantIntent)
		}
	}
}

func TestResolveDependencyStatus(t *testing.T) {
	cases := []struct {
		name  string
		build func(x *lineageFixture)
		want  string
	}{
		{
			name:  "finding without node",
			build: func(x *lineageFixture) { x.findings = append(x.findings, db.DBFinding{ID: 1, CreatedAt: lineageT0}) },
			want:  DependencyNoNode,
		},
		{
			name:  "node not in the exploration",
			build: func(x *lineageFixture) { x.finding(1, 4242, lineageT0) },
			want:  DependencyNodeMissing,
		},
		{
			name: "no producing intent",
			build: func(x *lineageFixture) {
				x.node(1, db.KindFinding, "confirmed")
				x.finding(1, 1, lineageT0)
			},
			want: DependencyNoProducingIntent,
		},
		{
			name: "producing intent without tool rows",
			build: func(x *lineageFixture) {
				x.node(1, db.KindFinding, "confirmed")
				x.node(2, db.KindIntent, "done")
				x.edge(2, 1, db.RelYields)
				x.finding(1, 1, lineageT0)
			},
			want: DependencyNoSteps,
		},
		{
			name: "producing intent with tool rows",
			build: func(x *lineageFixture) {
				x.node(1, db.KindFinding, "confirmed")
				x.node(2, db.KindIntent, "done")
				x.edge(2, 1, db.RelYields)
				x.finding(1, 1, lineageT0)
				x.act(5, 2, "tool_use", "bash", "u1", false, lineageT0)
			},
			want: DependencyOK,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := &lineageFixture{}
			c.build(x)
			if got := x.resolve(t, 1).DependencyStatus; got != c.want {
				t.Errorf("DependencyStatus = %q, want %q", got, c.want)
			}
		})
	}
}

func TestResolveRejectsEdgeToMissingNode(t *testing.T) {
	x := &lineageFixture{}
	x.node(1, db.KindFinding, "confirmed")
	x.edge(4711, 1, db.RelYields)
	x.finding(1, 1, lineageT0)

	_, err := Resolve(x.findings, x.nodes, x.edges, x.acts)
	if err == nil {
		t.Fatal("Resolve accepted an edge whose source node is not in the exploration")
	}
	if !strings.Contains(err.Error(), "4711") {
		t.Errorf("error %q does not name the missing node 4711", err)
	}
	if !errors.Is(err, ErrEdgeOutsideExploration) {
		t.Errorf("error %q is not ErrEdgeOutsideExploration", err)
	}
}

func TestResolveEmptyInput(t *testing.T) {
	got, err := Resolve(nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Resolve(empty): %v", err)
	}
	if len(got) != 0 {
		t.Errorf("Resolve(empty) returned %d lineages, want 0", len(got))
	}
}
