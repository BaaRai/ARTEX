package report

import (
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
func Resolve(findings []db.DBFinding, nodes []db.Node, edges []db.Edge, acts []db.Activity) ([]Lineage, error) {
	return nil, nil
}
