package db

import (
	"context"
	"errors"
	"time"
)

// Read-only snapshot of one task for the report export.
//
// The snapshot is one REPEATABLE READ, READ ONLY transaction. The caller reads
// in a fixed order and closes the snapshot before it validates or serves the
// result:
//
//  1. SecretSources and ForEachHarvestRow: what must be scrubbed.
//  2. Graph: the nodes (without payload) and edges of the exploration.
//  3. Findings, Retests, RetestSummaries, Credentials, NarrowActivity,
//     AssetCountsByType, ActivityNodeStats.
//  4. ForEachNodePayload, then ForEachActivity: the wide streams.
//
// A method of an earlier step cannot be called after a later step has started.
// At most one result set is open at a time: a callback of a ForEach method must
// not call the snapshot, and the snapshot refuses it.

var (
	// ErrReportTaskNotFound is returned when the task does not exist, is deleted or is archived.
	ErrReportTaskNotFound = errors.New("report export: task not found")
	// ErrReportOrder is returned when a read is attempted after a later step has started.
	ErrReportOrder = errors.New("report export: read out of order")
	// ErrReportBusy is returned when the snapshot is used while a result set is open.
	ErrReportBusy = errors.New("report export: snapshot used while a result set is open")
	// ErrReportClosed is returned when the snapshot is used after Close.
	ErrReportClosed = errors.New("report export: snapshot is closed")
)

var errReportNotImplemented = errors.New("report export: not implemented")

// Activity row sets of ForEachActivity.
const (
	ReportActivityLinked = "linked" // rows of the given intents
	ReportActivityFull   = "full"   // every row that belongs to a node
)

// ReportTask is the report view of the task row. Nullable columns are nil (ids,
// times) or empty (text).
type ReportTask struct {
	ID                int64
	Name              string
	CategoryID        *int64
	Status            string
	CompanyID         *int64
	ParentRef         string
	CreatedAt         time.Time
	FirstRunAt        *time.Time
	DeadlineAt        *time.Time
	CompletedAt       *time.Time
	UpdatedAt         time.Time
	TimeoutSeconds    int
	ExplorationID     int64
	ExplorationStatus string
	RoundNo           int64
	Description       string
	Goal              string
	SourceTaskIDs     []int64
}

// ReportSecretSources is the data the scrub list is built from. The environment
// values are passed through from the caller.
type ReportSecretSources struct {
	LLMAPIKeys  []string
	EnvAPIKey   string
	EnvProxy    string
	Credentials []ReportCredentialSecret
}

// ReportCredentialSecret is one current task credential with its password.
type ReportCredentialSecret struct {
	ID       int64
	Domain   string
	Username string
	Password string
}

// ReportHarvestRow is the part of an activity row that can hold a password:
// save_task_credential tool uses, graph_overview and list_task_credentials
// tool results.
type ReportHarvestRow struct {
	Kind   string
	Tool   string
	Detail string
}

// ReportNode is a node without payload.
type ReportNode struct {
	Node
	UpdatedAt   time.Time
	CompletedAt *time.Time
}

// ReportEdge is an exploration edge with its creation time.
type ReportEdge struct {
	Edge
	CreatedAt time.Time
}

// ReportGraph is the node and edge set of the task's exploration. Nodes are in
// id order, edges in (From, Rel, To) order.
type ReportGraph struct {
	Nodes []ReportNode
	Edges []ReportEdge
}

// DBNodes returns the nodes as the input of the lineage walk.
func (g ReportGraph) DBNodes() []Node { return nil }

// DBEdges returns the edges as the input of the lineage walk.
func (g ReportGraph) DBEdges() []Edge { return nil }

// ReportCredential is a task credential without its password.
type ReportCredential struct {
	ID              int64
	Domain          string
	Username        string
	Source          string
	Note            string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	PasswordPresent bool
	PasswordLen     int // characters
}

// ReportRetestSummary is the retest state of one finding. LatestCompleted is nil
// when no retest of the finding has completed.
type ReportRetestSummary struct {
	FindingID       int64
	Count           int
	Latest          FindingRetest
	LatestCompleted *FindingRetest
}

// ReportNodeActivity counts the exported-kind activity rows of one node.
type ReportNodeActivity struct {
	Rows    int
	FirstID int64
	LastID  int64
}

// ReportSnapshot is one open report snapshot. It is not safe for concurrent use.
type ReportSnapshot struct{}

// BeginReportSnapshot opens the snapshot for a task. deadline bounds the whole
// snapshot (context deadline and statement timeout). It returns
// ErrReportTaskNotFound when the task does not exist, is deleted or is archived.
func (d *DB) BeginReportSnapshot(ctx context.Context, taskID int64, deadline time.Duration) (*ReportSnapshot, error) {
	return nil, errReportNotImplemented
}

// Task returns the task row read when the snapshot began.
func (s *ReportSnapshot) Task() ReportTask { return ReportTask{} }

// Close ends the transaction. It is idempotent.
func (s *ReportSnapshot) Close() error { return errReportNotImplemented }

// SessionTimeouts returns the statement and idle-in-transaction timeouts in force
// inside the snapshot.
func (s *ReportSnapshot) SessionTimeouts() (statement, idle time.Duration, err error) {
	return 0, 0, errReportNotImplemented
}

// TransactionMode returns the isolation level and the read-only flag of the snapshot.
func (s *ReportSnapshot) TransactionMode() (isolation string, readOnly bool, err error) {
	return "", false, errReportNotImplemented
}

// SecretSources reads the keys of every LLM profile and the credentials of the task.
func (s *ReportSnapshot) SecretSources(envAPIKey, envProxy string) (ReportSecretSources, error) {
	return ReportSecretSources{}, errReportNotImplemented
}

// ForEachHarvestRow calls fn for every row that can hold a password, from the
// exploration's activity and from the retest conversations of the task's findings.
func (s *ReportSnapshot) ForEachHarvestRow(fn func(ReportHarvestRow) error) error {
	return errReportNotImplemented
}

// Graph reads the nodes (without payload) and the edges.
func (s *ReportSnapshot) Graph() (ReportGraph, error) {
	return ReportGraph{}, errReportNotImplemented
}

// Findings reads every finding of the task, in severity rank then id order.
func (s *ReportSnapshot) Findings() ([]DBFinding, error) { return nil, errReportNotImplemented }

// Retests reads every retest of the task's findings, in (finding, id) order,
// without the snapshot column.
func (s *ReportSnapshot) Retests() ([]FindingRetest, error) { return nil, errReportNotImplemented }

// RetestSummaries reads count, latest and latest completed retest per finding.
func (s *ReportSnapshot) RetestSummaries() (map[int64]ReportRetestSummary, error) {
	return nil, errReportNotImplemented
}

// Credentials reads the task credentials without passwords, in id order.
func (s *ReportSnapshot) Credentials() ([]ReportCredential, error) {
	return nil, errReportNotImplemented
}

// NarrowActivity reads the rows of the given intents without payload.
func (s *ReportSnapshot) NarrowActivity(intentIDs []int64) ([]Activity, error) {
	return nil, errReportNotImplemented
}

// AssetCountsByType counts the task's own assets by type.
func (s *ReportSnapshot) AssetCountsByType() (map[string]int, error) {
	return nil, errReportNotImplemented
}

// ActivityNodeStats counts the exported-kind activity rows per node.
func (s *ReportSnapshot) ActivityNodeStats() (map[int64]ReportNodeActivity, error) {
	return nil, errReportNotImplemented
}

// ForEachNodePayload calls fn with the payload JSON of every node, in id order.
func (s *ReportSnapshot) ForEachNodePayload(fn func(nodeID int64, payload string) error) error {
	return errReportNotImplemented
}

// ForEachActivity calls fn with every activity row of the set, in id order, with
// its payload.
func (s *ReportSnapshot) ForEachActivity(mode string, intentIDs []int64, fn func(Activity) error) error {
	return errReportNotImplemented
}
