package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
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
//
// Nullable columns are scanned into Null types. NULL becomes the empty string
// for text, and nil for ids, times and counters. Every time is in UTC. Errors
// carry the statement's purpose and the cause, never row content.

var (
	// ErrReportTaskNotFound is returned when the task does not exist, is deleted or is archived.
	ErrReportTaskNotFound = errors.New("report export: task not found")
	// ErrReportOrder is returned when a read is attempted after a later step has started.
	ErrReportOrder = errors.New("report export: read out of order")
	// ErrReportBusy is returned when the snapshot is used while a result set is open.
	ErrReportBusy = errors.New("report export: snapshot used while a result set is open")
	// ErrReportClosed is returned when the snapshot is used after Close.
	ErrReportClosed = errors.New("report export: snapshot is closed")
	// ErrReportEdgeOutsideExploration is returned when an edge of the exploration joins a node of another one.
	ErrReportEdgeOutsideExploration = errors.New("report export: edge joins a node outside the exploration")
)

// Activity row sets of ForEachActivity.
const (
	ReportActivityLinked = "linked" // rows of the given intents
	ReportActivityFull   = "full"   // every row that belongs to a node
)

const (
	// reportIdleTimeout is set for the snapshot so that a role or database
	// default cannot end it while the caller writes to disk between fetches.
	reportIdleTimeout = 60 * time.Second
	// reportActivityPage is the number of wide activity rows per query.
	reportActivityPage = 256
)

// reportStage is the step of the fixed read order.
type reportStage int

const (
	stageSecrets reportStage = iota + 1
	stageGraph
	stageAggregates
	stageStreams
)

func (g reportStage) String() string {
	switch g {
	case stageSecrets:
		return "secrets"
	case stageGraph:
		return "graph"
	case stageAggregates:
		return "aggregates"
	case stageStreams:
		return "streams"
	}
	return "unknown"
}

// reportKindFilter excludes the reasoning and accounting rows. IS DISTINCT FROM keeps
// the rows whose kind is NULL.
const reportKindFilter = `kind IS DISTINCT FROM 'thinking' AND kind IS DISTINCT FROM 'usage'`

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
	LLMProxies  []string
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
func (g ReportGraph) DBNodes() []Node {
	out := make([]Node, len(g.Nodes))
	for i, n := range g.Nodes {
		out[i] = n.Node
	}
	return out
}

// DBEdges returns the edges as the input of the lineage walk.
func (g ReportGraph) DBEdges() []Edge {
	out := make([]Edge, len(g.Edges))
	for i, e := range g.Edges {
		out[i] = e.Edge
	}
	return out
}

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

// ReportNodeActivity counts the activity rows of one node, without the
// reasoning and accounting kinds.
type ReportNodeActivity struct {
	Rows    int
	FirstID int64
	LastID  int64
}

// ReportSnapshot is one open report snapshot. It is not safe for concurrent use.
type ReportSnapshot struct {
	tx     *sql.Tx
	ctx    context.Context
	cancel context.CancelFunc
	task   ReportTask
	stage  reportStage
	busy   bool
	closed bool
}

// BeginReportSnapshot opens the snapshot for a task. deadline bounds the whole
// snapshot (context deadline and statement timeout). It returns
// ErrReportTaskNotFound when the task does not exist, is deleted or is archived.
// The caller must Close the snapshot.
func (d *DB) BeginReportSnapshot(ctx context.Context, taskID int64, deadline time.Duration) (*ReportSnapshot, error) {
	if deadline <= 0 {
		return nil, fmt.Errorf("report export: the deadline must be positive, got %v", deadline)
	}
	sctx, cancel := context.WithTimeout(ctx, deadline)
	tx, err := d.BeginTx(sctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("report export: begin snapshot: %w", err)
	}
	s := &ReportSnapshot{tx: tx, ctx: sctx, cancel: cancel}
	if err := s.init(taskID, deadline); err != nil {
		if cerr := s.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, err
	}
	return s, nil
}

// init sets the timeouts and re-reads the task inside the snapshot. The first
// statement fixes the snapshot, so the task row and everything after it agree.
func (s *ReportSnapshot) init(taskID int64, deadline time.Duration) error {
	stmtMS := deadline.Milliseconds()
	if stmtMS < 1 {
		stmtMS = 1
	}
	// set_config(..., true) is SET LOCAL: it ends with the transaction and
	// never reaches the pooled connection.
	if _, err := s.tx.ExecContext(s.ctx,
		`SELECT set_config('statement_timeout', $1, true), set_config('idle_in_transaction_session_timeout', $2, true)`,
		strconv.FormatInt(stmtMS, 10), strconv.FormatInt(reportIdleTimeout.Milliseconds(), 10)); err != nil {
		return s.wrap("set timeouts", err)
	}

	var (
		t                               ReportTask
		category, company               sql.NullInt64
		parentRef                       sql.NullString
		firstRun, deadlineAt, completed sql.NullTime
		sources                         string
	)
	err := s.tx.QueryRowContext(s.ctx, `
SELECT t.id, t.name, t.category_id, t.status, t.company_id, t.parent_ref, t.created_at, t.first_run_at, t.deadline_at,
       t.completed_at, t.updated_at, t.timeout_seconds, t.exploration_id, e.status, e.round_no, t.description, t.goal,
       array_to_string(ARRAY(SELECT r.source_task_id FROM task_relations r WHERE r.task_id = t.id ORDER BY r.source_task_id), '|')
  FROM tasks t JOIN explorations e ON e.id = t.exploration_id
 WHERE t.id = $1 AND t.deleted_at IS NULL AND t.archived_at IS NULL`, taskID).Scan(
		&t.ID, &t.Name, &category, &t.Status, &company, &parentRef, &t.CreatedAt, &firstRun, &deadlineAt,
		&completed, &t.UpdatedAt, &t.TimeoutSeconds, &t.ExplorationID, &t.ExplorationStatus, &t.RoundNo, &t.Description, &t.Goal,
		&sources)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrReportTaskNotFound
	}
	if err != nil {
		return s.wrap("read task", err)
	}
	t.CategoryID, t.CompanyID = nullInt64Ptr(category), nullInt64Ptr(company)
	t.ParentRef = parentRef.String
	t.CreatedAt, t.UpdatedAt = t.CreatedAt.UTC(), t.UpdatedAt.UTC()
	t.FirstRunAt, t.DeadlineAt, t.CompletedAt = nullTimePtr(firstRun), nullTimePtr(deadlineAt), nullTimePtr(completed)
	if sources != "" {
		for _, part := range strings.Split(sources, "|") {
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil {
				return s.wrap("read task sources", err)
			}
			t.SourceTaskIDs = append(t.SourceTaskIDs, id)
		}
	}
	s.task = t
	return nil
}

// Task returns the task row read when the snapshot began.
func (s *ReportSnapshot) Task() ReportTask { return s.task }

// Close ends the transaction. It is idempotent and safe to call after the
// context ended the transaction.
func (s *ReportSnapshot) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.tx.Rollback()
	s.cancel()
	// ErrTxDone: the context already ended the transaction.
	if err != nil && !errors.Is(err, sql.ErrTxDone) {
		return fmt.Errorf("report export: close snapshot: %w", err)
	}
	return nil
}

// enter checks that the snapshot may run a read of the given step; stage 0 is
// not part of the read order.
func (s *ReportSnapshot) enter(stage reportStage) error {
	if s.closed {
		return ErrReportClosed
	}
	if s.busy {
		return ErrReportBusy
	}
	if err := s.ctx.Err(); err != nil {
		return fmt.Errorf("report export: snapshot ended: %w", err)
	}
	if stage == 0 {
		return nil
	}
	if s.stage > stage {
		return fmt.Errorf("%w: a %s read after the %s step started", ErrReportOrder, stage, s.stage)
	}
	s.stage = stage
	return nil
}

// wrap names the failed statement. A context that ended is reported as such,
// because the transaction errors that follow it are not informative.
func (s *ReportSnapshot) wrap(what string, err error) error {
	if cerr := s.ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
		return fmt.Errorf("report export: %s: %w (%s)", what, cerr, err)
	}
	return fmt.Errorf("report export: %s: %w", what, err)
}

// each runs one query and calls scan for every row. The result set is closed
// before each returns, and rows.Err() is fatal. An error of scan is returned
// unchanged.
func (s *ReportSnapshot) each(what, query string, args []any, scan func(*sql.Rows) error) error {
	rows, err := s.tx.QueryContext(s.ctx, query, args...)
	if err != nil {
		return s.wrap(what, err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return s.wrap(what, err)
	}
	if err := rows.Close(); err != nil {
		return s.wrap(what, err)
	}
	return nil
}

// scanErr names the statement whose row could not be read.
func (s *ReportSnapshot) scanErr(what string, err error) error {
	return s.wrap(what+": scan", err)
}

// SessionTimeouts returns the statement and idle-in-transaction timeouts in force
// inside the snapshot.
func (s *ReportSnapshot) SessionTimeouts() (statement, idle time.Duration, err error) {
	if err := s.enter(0); err != nil {
		return 0, 0, err
	}
	var stmtMS, idleMS int64
	if err := s.tx.QueryRowContext(s.ctx, `
SELECT (SELECT setting::bigint FROM pg_settings WHERE name = 'statement_timeout'),
       (SELECT setting::bigint FROM pg_settings WHERE name = 'idle_in_transaction_session_timeout')`).Scan(&stmtMS, &idleMS); err != nil {
		return 0, 0, s.wrap("read timeouts", err)
	}
	return time.Duration(stmtMS) * time.Millisecond, time.Duration(idleMS) * time.Millisecond, nil
}

// TransactionMode returns the isolation level and the read-only flag of the snapshot.
func (s *ReportSnapshot) TransactionMode() (isolation string, readOnly bool, err error) {
	if err := s.enter(0); err != nil {
		return "", false, err
	}
	if err := s.tx.QueryRowContext(s.ctx,
		`SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only') = 'on'`).Scan(&isolation, &readOnly); err != nil {
		return "", false, s.wrap("read transaction mode", err)
	}
	return isolation, readOnly, nil
}

// SecretSources reads the keys and proxy URLs of every LLM profile and the credentials of the
// task, and carries the environment values through.
func (s *ReportSnapshot) SecretSources(envAPIKey, envProxy string) (ReportSecretSources, error) {
	out := ReportSecretSources{EnvAPIKey: envAPIKey, EnvProxy: envProxy}
	if err := s.enter(stageSecrets); err != nil {
		return out, err
	}
	if err := s.each("read llm keys", `SELECT api_key FROM llm_profiles WHERE api_key IS NOT NULL AND api_key <> '' ORDER BY id`, nil,
		func(r *sql.Rows) error {
			var key string
			if err := r.Scan(&key); err != nil {
				return s.scanErr("read llm keys", err)
			}
			out.LLMAPIKeys = append(out.LLMAPIKeys, key)
			return nil
		}); err != nil {
		return ReportSecretSources{}, err
	}
	if err := s.each("read llm proxies", `SELECT proxy FROM llm_profiles WHERE proxy IS NOT NULL AND proxy <> '' ORDER BY id`, nil,
		func(r *sql.Rows) error {
			var proxy string
			if err := r.Scan(&proxy); err != nil {
				return s.scanErr("read llm proxies", err)
			}
			out.LLMProxies = append(out.LLMProxies, proxy)
			return nil
		}); err != nil {
		return ReportSecretSources{}, err
	}
	if err := s.each("read credential secrets", `SELECT id, domain, username, password FROM task_credentials WHERE task_id = $1 AND password <> '' ORDER BY id`,
		[]any{s.task.ID}, func(r *sql.Rows) error {
			var c ReportCredentialSecret
			if err := r.Scan(&c.ID, &c.Domain, &c.Username, &c.Password); err != nil {
				return s.scanErr("read credential secrets", err)
			}
			out.Credentials = append(out.Credentials, c)
			return nil
		}); err != nil {
		return ReportSecretSources{}, err
	}
	return out, nil
}

// harvestShape selects the three row shapes that can hold a password. The alias
// is the table alias, the column list is the same for both tables.
const harvestShape = `((%[1]s.kind = 'tool_use' AND %[1]s.tool = 'save_task_credential')
   OR (%[1]s.kind = 'tool_result' AND %[1]s.tool IN ('graph_overview', 'list_task_credentials')))`

// ForEachHarvestRow calls fn for every row that can hold a password: first the
// exploration's activity, then the activity of the retest conversations of the
// task's findings, each in id order. An error of fn stops the iteration and is
// returned unchanged.
func (s *ReportSnapshot) ForEachHarvestRow(fn func(ReportHarvestRow) error) error {
	if err := s.enter(stageSecrets); err != nil {
		return err
	}
	s.busy = true
	defer func() { s.busy = false }()

	scan := func(what string) func(*sql.Rows) error {
		return func(r *sql.Rows) error {
			var row ReportHarvestRow
			var detail sql.NullString
			if err := r.Scan(&row.Kind, &row.Tool, &detail); err != nil {
				return s.scanErr(what, err)
			}
			row.Detail = detail.String
			return fn(row)
		}
	}
	if err := s.each("read activity harvest rows",
		`SELECT a.kind, a.tool, a.detail FROM activity a WHERE a.exploration_id = $1 AND `+fmt.Sprintf(harvestShape, "a")+` ORDER BY a.id`,
		[]any{s.task.ExplorationID}, scan("read activity harvest rows")); err != nil {
		return err
	}
	return s.each("read conversation harvest rows", `
SELECT c.kind, c.tool, c.detail
  FROM conversation_activities c
 WHERE c.conversation_id IN (SELECT r.conversation_id FROM finding_retests r JOIN findings f ON f.id = r.finding_id
                              WHERE f.task_id = $1 AND r.conversation_id IS NOT NULL)
   AND `+fmt.Sprintf(harvestShape, "c")+` ORDER BY c.id`,
		[]any{s.task.ID}, scan("read conversation harvest rows"))
}

// Graph reads the nodes (without payload) and the edges.
func (s *ReportSnapshot) Graph() (ReportGraph, error) {
	if err := s.enter(stageGraph); err != nil {
		return ReportGraph{}, err
	}
	var g ReportGraph
	index := map[int64]int{}
	if err := s.each("read nodes", `
SELECT id, kind, priority, state, origin, owner, blocked_reason, delete_reason, created_at, updated_at, completed_at
  FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id`, []any{s.task.ExplorationID}, func(r *sql.Rows) error {
		var n ReportNode
		var origin, owner, blocked, deleteReason sql.NullString
		var completed sql.NullTime
		if err := r.Scan(&n.ID, &n.Kind, &n.Priority, &n.State, &origin, &owner, &blocked, &deleteReason, &n.CreatedAt, &n.UpdatedAt, &completed); err != nil {
			return s.scanErr("read nodes", err)
		}
		n.Origin, n.Owner, n.BlockedReason, n.DeleteReason = origin.String, owner.String, blocked.String, deleteReason.String
		n.CreatedAt, n.UpdatedAt, n.CompletedAt = n.CreatedAt.UTC(), n.UpdatedAt.UTC(), nullTimePtr(completed)
		index[n.ID] = len(g.Nodes)
		g.Nodes = append(g.Nodes, n)
		return nil
	}); err != nil {
		return ReportGraph{}, err
	}
	// Anchors are read through the node table, so a stray anchor of another exploration cannot enter.
	if err := s.each("read anchors", `
SELECT a.node_id, a.asset_id FROM exploration_anchors a JOIN exploration_nodes n ON n.id = a.node_id
 WHERE n.exploration_id = $1 ORDER BY a.node_id, a.asset_id`, []any{s.task.ExplorationID}, func(r *sql.Rows) error {
		var node, asset int64
		if err := r.Scan(&node, &asset); err != nil {
			return s.scanErr("read anchors", err)
		}
		i, ok := index[node]
		if !ok {
			return fmt.Errorf("report export: read anchors: node %d is not in the exploration", node)
		}
		g.Nodes[i].Anchors = append(g.Nodes[i].Anchors, asset)
		return nil
	}); err != nil {
		return ReportGraph{}, err
	}
	if err := s.each("read edges", `
SELECT src_id, rel, dst_id, created_at FROM exploration_edges WHERE exploration_id = $1 ORDER BY src_id, rel, dst_id`,
		[]any{s.task.ExplorationID}, func(r *sql.Rows) error {
			var e ReportEdge
			if err := r.Scan(&e.From, &e.Rel, &e.To, &e.CreatedAt); err != nil {
				return s.scanErr("read edges", err)
			}
			if _, ok := index[e.From]; !ok {
				return fmt.Errorf("%w: an edge starts at node %d", ErrReportEdgeOutsideExploration, e.From)
			}
			if _, ok := index[e.To]; !ok {
				return fmt.Errorf("%w: an edge ends at node %d", ErrReportEdgeOutsideExploration, e.To)
			}
			e.CreatedAt = e.CreatedAt.UTC()
			g.Edges = append(g.Edges, e)
			return nil
		}); err != nil {
		return ReportGraph{}, err
	}
	return g, nil
}

// Findings reads every finding of the task, in severity rank then id order.
func (s *ReportSnapshot) Findings() ([]DBFinding, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	var out []DBFinding
	err := s.each("read findings", `
SELECT f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary, f.evidence, f.worker,
       f.asset_ids::text, COALESCE(f.status, 'pending'), f.report, f.created_at, f.evidence_version, f.report_evidence_version,
       (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id = f.id), f.ticket_id
  FROM findings f
 WHERE f.task_id = $1
 ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id`,
		[]any{s.task.ID}, func(r *sql.Rows) error {
			var f DBFinding
			var task, node sql.NullInt64
			var assets string
			if err := r.Scan(&f.ID, &task, &node, &f.VulnClass, &f.Name, &f.Severity, &f.Summary, &f.Evidence, &f.Worker,
				&assets, &f.Status, &f.Report, &f.CreatedAt, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount, &f.TicketID); err != nil {
				return s.scanErr("read findings", err)
			}
			f.TaskID, f.NodeID = nullInt64Ptr(task), nullInt64Ptr(node)
			f.CreatedAt = f.CreatedAt.UTC()
			if err := json.Unmarshal([]byte(assets), &f.AssetIDs); err != nil {
				return fmt.Errorf("report export: read findings: asset ids of finding %d: %w", f.ID, err)
			}
			out = append(out, f)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// retestExport lists the retest columns without the snapshot.
const retestExport = `r.id, r.finding_id, r.conversation_id, r.status, r.verdict, r.notes, r.summary, r.evidence, r.error, r.created_at, r.started_at, r.finished_at`

// scanReportRetest reads the retest columns; extra receives further columns after them.
func scanReportRetest(r *sql.Rows, extra ...any) (FindingRetest, error) {
	var x FindingRetest
	var conv sql.NullInt64
	var started, finished sql.NullTime
	dest := append([]any{&x.ID, &x.FindingID, &conv, &x.Status, &x.Verdict, &x.Notes, &x.Summary, &x.Evidence, &x.Error, &x.CreatedAt, &started, &finished}, extra...)
	if err := r.Scan(dest...); err != nil {
		return FindingRetest{}, err
	}
	x.ConversationID = nullInt64Ptr(conv)
	x.CreatedAt = x.CreatedAt.UTC()
	x.StartedAt, x.FinishedAt = nullTimePtr(started), nullTimePtr(finished)
	return x, nil
}

// Retests reads every retest of the task's findings, in (finding, id) order,
// without the snapshot column.
func (s *ReportSnapshot) Retests() ([]FindingRetest, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	var out []FindingRetest
	err := s.each("read retests", `
SELECT `+retestExport+`
  FROM finding_retests r JOIN findings f ON f.id = r.finding_id
 WHERE f.task_id = $1 ORDER BY r.finding_id, r.id`, []any{s.task.ID}, func(r *sql.Rows) error {
		x, err := scanReportRetest(r)
		if err != nil {
			return s.scanErr("read retests", err)
		}
		out = append(out, x)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RetestSummaries reads count, latest and latest completed retest per finding.
// Findings without retests are absent.
func (s *ReportSnapshot) RetestSummaries() (map[int64]ReportRetestSummary, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	out := map[int64]ReportRetestSummary{}
	if err := s.each("read latest retests", `
SELECT DISTINCT ON (r.finding_id) `+retestExport+`, count(*) OVER (PARTITION BY r.finding_id)
  FROM finding_retests r JOIN findings f ON f.id = r.finding_id
 WHERE f.task_id = $1 ORDER BY r.finding_id, r.id DESC`, []any{s.task.ID}, func(r *sql.Rows) error {
		var count int
		x, err := scanReportRetest(r, &count)
		if err != nil {
			return s.scanErr("read latest retests", err)
		}
		out[x.FindingID] = ReportRetestSummary{FindingID: x.FindingID, Count: count, Latest: x}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := s.each("read latest completed retests", `
SELECT DISTINCT ON (r.finding_id) `+retestExport+`
  FROM finding_retests r JOIN findings f ON f.id = r.finding_id
 WHERE f.task_id = $1 AND r.status = 'completed' ORDER BY r.finding_id, r.id DESC`, []any{s.task.ID}, func(r *sql.Rows) error {
		x, err := scanReportRetest(r)
		if err != nil {
			return s.scanErr("read latest completed retests", err)
		}
		sum, ok := out[x.FindingID]
		if !ok {
			return fmt.Errorf("report export: read latest completed retests: finding %d has no latest retest", x.FindingID)
		}
		sum.LatestCompleted = &x
		out[x.FindingID] = sum
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// Credentials reads the task credentials without passwords, in id order.
func (s *ReportSnapshot) Credentials() ([]ReportCredential, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	var out []ReportCredential
	err := s.each("read credentials", `
SELECT id, domain, username, source, note, created_at, updated_at, password <> '', char_length(password)
  FROM task_credentials WHERE task_id = $1 ORDER BY id`, []any{s.task.ID}, func(r *sql.Rows) error {
		var c ReportCredential
		if err := r.Scan(&c.ID, &c.Domain, &c.Username, &c.Source, &c.Note, &c.CreatedAt, &c.UpdatedAt, &c.PasswordPresent, &c.PasswordLen); err != nil {
			return s.scanErr("read credentials", err)
		}
		c.CreatedAt, c.UpdatedAt = c.CreatedAt.UTC(), c.UpdatedAt.UTC()
		out = append(out, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// NarrowActivity reads the rows of the given intents without payload, in id
// order: id, node, kind, tool, tool use id, error flag, stored summary and time.
// Reasoning and accounting rows are not part of it; rows with a NULL kind are.
func (s *ReportSnapshot) NarrowActivity(intentIDs []int64) ([]Activity, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	if len(intentIDs) == 0 {
		return nil, nil
	}
	var out []Activity
	err := s.each("read narrow activity", `
SELECT id, node_id, kind, tool, tool_use_id, is_error, summary, created_at
  FROM activity
 WHERE exploration_id = $1 AND node_id = ANY($2::bigint[]) AND `+reportKindFilter+`
 ORDER BY id`, []any{s.task.ExplorationID, intentIDs}, func(r *sql.Rows) error {
		var a Activity
		var node sql.NullInt64
		var kind, tool, toolUseID, summary sql.NullString
		if err := r.Scan(&a.ID, &node, &kind, &tool, &toolUseID, &a.IsError, &summary, &a.CreatedAt); err != nil {
			return s.scanErr("read narrow activity", err)
		}
		a.NodeID = nullInt64Ptr(node)
		a.Kind, a.Tool, a.ToolUseID, a.Summary = kind.String, tool.String, toolUseID.String, summary.String
		a.CreatedAt = a.CreatedAt.UTC()
		out = append(out, a)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AssetCountsByType counts the task's own assets by type: the assets linked to
// the task and the assets that list the task in task_ids, each asset once.
func (s *ReportSnapshot) AssetCountsByType() (map[string]int, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	out := map[string]int{}
	err := s.each("count assets", `
SELECT a.type, count(*) FROM assets a
 WHERE a.task_ids @> ARRAY[$1::bigint]
    OR EXISTS (SELECT 1 FROM task_asset_links l WHERE l.task_id = $1 AND l.asset_id = a.id)
 GROUP BY a.type`, []any{s.task.ID}, func(r *sql.Rows) error {
		var typ string
		var n int
		if err := r.Scan(&typ, &n); err != nil {
			return s.scanErr("count assets", err)
		}
		out[typ] = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ActivityNodeStats counts the activity rows per node, without the reasoning and
// accounting kinds. Nodes without rows are absent.
func (s *ReportSnapshot) ActivityNodeStats() (map[int64]ReportNodeActivity, error) {
	if err := s.enter(stageAggregates); err != nil {
		return nil, err
	}
	out := map[int64]ReportNodeActivity{}
	err := s.each("count node activity", `
SELECT node_id, count(*), min(id), max(id) FROM activity
 WHERE exploration_id = $1 AND node_id IS NOT NULL AND `+reportKindFilter+`
 GROUP BY node_id`, []any{s.task.ExplorationID}, func(r *sql.Rows) error {
		var node int64
		var st ReportNodeActivity
		if err := r.Scan(&node, &st.Rows, &st.FirstID, &st.LastID); err != nil {
			return s.scanErr("count node activity", err)
		}
		out[node] = st
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ForEachNodePayload calls fn with the payload JSON of every node, in id order.
// An error of fn stops the iteration and is returned unchanged.
func (s *ReportSnapshot) ForEachNodePayload(fn func(nodeID int64, payload string) error) error {
	if err := s.enter(stageStreams); err != nil {
		return err
	}
	s.busy = true
	defer func() { s.busy = false }()
	return s.each("read node payloads", `SELECT id, payload::text FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id`,
		[]any{s.task.ExplorationID}, func(r *sql.Rows) error {
			var id int64
			var payload string
			if err := r.Scan(&id, &payload); err != nil {
				return s.scanErr("read node payloads", err)
			}
			return fn(id, payload)
		})
}

const activityWideCols = `id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata::text,
       input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg, created_at`

// ForEachActivity calls fn with every activity row of the set, in id order, with
// its payload. ReportActivityLinked is the rows of intentIDs; ReportActivityFull
// is every row that belongs to a node. Reasoning and accounting rows are never
// part of either; rows with NULL columns are. The rows are read in pages by id,
// so the database never sorts the payloads. An error of fn stops the iteration
// and is returned unchanged.
func (s *ReportSnapshot) ForEachActivity(mode string, intentIDs []int64, fn func(Activity) error) error {
	var filter string
	var extra []any
	switch mode {
	case ReportActivityLinked:
		filter = `AND node_id = ANY($3::bigint[])`
		extra = []any{intentIDs}
	case ReportActivityFull:
		filter = `AND node_id IS NOT NULL`
	default:
		return fmt.Errorf("report export: unknown activity row set %q", mode)
	}
	if err := s.enter(stageStreams); err != nil {
		return err
	}
	if mode == ReportActivityLinked && len(intentIDs) == 0 {
		return nil
	}
	s.busy = true
	defer func() { s.busy = false }()

	limitArg := "$3"
	if extra != nil {
		limitArg = "$4"
	}
	query := `SELECT ` + activityWideCols + ` FROM activity
 WHERE exploration_id = $1 AND id > $2 ` + filter + ` AND ` + reportKindFilter + `
 ORDER BY id LIMIT ` + limitArg
	var last int64
	for {
		args := append([]any{s.task.ExplorationID, last}, extra...)
		args = append(args, reportActivityPage)
		n := 0
		if err := s.each("read activity", query, args, func(r *sql.Rows) error {
			a, err := scanWideActivity(r)
			if err != nil {
				return s.scanErr("read activity", err)
			}
			last = a.ID
			n++
			return fn(a)
		}); err != nil {
			return err
		}
		if n < reportActivityPage {
			return nil
		}
	}
}

func scanWideActivity(r *sql.Rows) (Activity, error) {
	var a Activity
	var node sql.NullInt64
	var worker, kind, tool, toolUseID, summary, detail sql.NullString
	var metadata string
	var in, out, cacheRead, cacheWrite, mainSeg sql.NullInt32
	if err := r.Scan(&a.ID, &node, &worker, &kind, &tool, &toolUseID, &a.IsError, &summary, &detail, &metadata,
		&in, &out, &cacheRead, &cacheWrite, &mainSeg, &a.CreatedAt); err != nil {
		return Activity{}, err
	}
	a.NodeID = nullInt64Ptr(node)
	a.Worker, a.Kind, a.Tool, a.ToolUseID, a.Summary, a.Detail = worker.String, kind.String, tool.String, toolUseID.String, summary.String, detail.String
	a.Metadata = json.RawMessage(metadata)
	a.InputTokens, a.OutputTokens = nullInt32Ptr(in), nullInt32Ptr(out)
	a.CacheReadTokens, a.CacheWriteTokens = nullInt32Ptr(cacheRead), nullInt32Ptr(cacheWrite)
	a.MainSeg = nullInt32Ptr(mainSeg)
	a.CreatedAt = a.CreatedAt.UTC()
	return a, nil
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	return &v.Int64
}

func nullInt32Ptr(v sql.NullInt32) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int32)
	return &n
}

func nullTimePtr(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}
