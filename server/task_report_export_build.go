package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/report"
)

// Activity row sets of the export parameter.
const (
	reportActivityLinked = "linked"
	reportActivityFull   = "full"
	reportActivityNone   = "none"
)

// resultExcerptRunes is the length of the result excerpt of reproduction.csv.
const resultExcerptRunes = 2000

// Members of the bundle in ZIP order. The three activity-derived files are left out by activity=none.
var reportMembers = []string{"manifest.json", "task.csv", "findings.csv", "retests.csv", "finding_dependencies.csv",
	"finding_steps.csv", "reproduction.csv", "activity.csv", "graph_nodes.csv", "graph_edges.csv", "credentials.csv"}

var reportActivityDerived = map[string]bool{"finding_steps.csv": true, "reproduction.csv": true, "activity.csv": true}

// Column lists of the files; the (L) columns carry the _truncated, _bytes and _guarded flags.
const (
	colsTask = "id,name,category_id,status,company_id,parent_ref,created_at,first_run_at,deadline_at,completed_at,updated_at," +
		"timeout_seconds,exploration_id,exploration_status,round_no,description,description_truncated,description_bytes,description_guarded," +
		"goal,goal_truncated,goal_bytes,goal_guarded,source_task_ids"
	colsFindings = "id,task_id,node_id,severity,status,worker,created_at,evidence_version,report_evidence_version,vulnclass,name,ticket_id,title," +
		"report_stale,asset_ids,asset_count,traffic_binding_count,summary,evidence,evidence_truncated,evidence_bytes,evidence_guarded," +
		"report,report_truncated,report_bytes,report_guarded,dependency_status,producing_intent_ids,lineage_node_count,lineage_intent_count," +
		"lineage_truncated,step_count,finding_anchor_activity_id,anchor_method,followup_intent_ids,proved_goal_node_ids,retest_count," +
		"last_retest_id,last_retest_status,last_retest_verdict,last_retest_created_at,last_retest_started_at,last_retest_finished_at," +
		"last_completed_retest_id,last_completed_retest_verdict,last_completed_retest_finished_at"
	colsRetests = "id,finding_id,conversation_id,status,verdict,created_at,started_at,finished_at,duration_ms,notes,error," +
		"summary,summary_truncated,summary_bytes,summary_guarded,evidence,evidence_truncated,evidence_bytes,evidence_guarded"
	colsDependencies = "finding_id,node_id,depth,role,via_rel,from_node_id,node_kind,node_state"
	colsSteps        = "finding_id,seq,intent_node_id,depth,role,activity_id,created_at,worker,kind,tool,tool_use_id,paired_activity_id," +
		"is_error,phase,command,command_truncated,command_bytes,command_guarded"
	colsReproduction = "finding_id,severity,status,title,last_retest_verdict,last_retest_finished_at,seq,phase,intent_node_id,intent_summary," +
		"depth,activity_id,created_at,tool,is_error,command,command_truncated,command_bytes,command_guarded," +
		"result_activity_id,result_is_error,result_excerpt"
	colsActivity = "id,created_at,node_id,node_kind,worker,main_seg,kind,tool,tool_use_id,is_error,summary,detail,detail_truncated," +
		"detail_bytes,detail_guarded,metadata,input_tokens,output_tokens,cache_read_tokens,cache_write_tokens"
	colsNodes = "id,kind,state,priority,origin,owner,blocked_reason,delete_reason,created_at,updated_at,completed_at,summary," +
		"payload,payload_truncated,payload_bytes,payload_guarded,asset_ids,finding_id,activity_rows,first_activity_id,last_activity_id"
	colsEdges       = "src_id,rel,dst_id,created_at"
	colsCredentials = "id,domain,username,source,note,created_at,updated_at,password_present,password_len,scrubbed"
)

// reportNotes are the fixed notes of the manifest.
var reportNotes = []string{
	"Lineage is declared provenance: it follows the dependencies the agents recorded as graph edges, not what a worker actually read.",
	"The stored activity log can be incomplete: activity writes that cannot be persisted are dropped at record time.",
	"A finding without steps may have lost its rows at record time, may belong to a planner or main-agent session (not part of this bundle), or may depend on work outside its lineage.",
	"Secret scrubbing covers the secrets ARTEX knows (LLM keys, task credentials including rotated and deleted ones that a tool saw, environment keys) as raw text, JSON-escaped (with and without HTML escaping), URL-escaped for a query and for a path, as the password part of URL userinfo (user:password@host) and as basic-authentication base64 of user:password with and without padding; the percent-escaped forms are also matched with lowercase hex digits. The proxy passwords of the environment and of the LLM profiles are covered the same way (a profile proxy URL that cannot be parsed is skipped and counted in unparseable_proxy_urls). A password no tool ever saw cannot be scrubbed. Other encodings, secrets ARTEX does not know and secrets shorter than 8 characters remain (see short_secrets_not_scrubbed).",
	"The tool payloads of insert_assets inputs and list_assets results can contain asset authentication data (auth, params, extra).",
	"Findings inherited from source tasks are not walked: their lineage lives in the source task.",
	"reproduction.csv lists one row per tool_use. Tool_result rows without a matching tool_use, and repeated results of the same call, appear only in finding_steps.csv.",
	"result_excerpt is cut at 2,000 characters without a truncation flag.",
	"With activity=none the step-related columns of findings.csv (step_count, finding_anchor_activity_id and anchor_method) are still filled, although activity.csv, finding_steps.csv and reproduction.csv are not part of the bundle.",
	"A string cell that starts with a formula character, or has one after a semicolon, got a leading apostrophe; the long-text columns say so in <column>_guarded. The unmodified text is in ARTEX.",
}

const reportClassification = "confidential client data, including raw evidence"

// Errors of the builder that the error log names by a fixed code (see reportErrorReason).
var (
	errStepCountMismatch  = errors.New("report export: step row count mismatch")
	errUnexpectedStepKind = errors.New("report export: unexpected step row kind")
	errOrphanToolResult   = errors.New("report export: tool_result without tool_use")
	errScrubFailed        = errors.New("report export: scrubber failure")
)

// stepRef points at one step of one finding's lineage.
type stepRef struct{ fi, idx int }

// stepError names the phase that failed. The audit log carries the phase and the error class, never
// the text of an error, which can echo data.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.step + ": " + e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

func step(name string, err error) error {
	if err == nil {
		return nil
	}
	return &stepError{step: name, err: err}
}

// reportBuilder is one export run: it reads the snapshot in the fixed order, writes the members into
// the staging directory and packs them.
type reportBuilder struct {
	ctx    context.Context
	dir    string
	mode   string
	budget *sizeBudget
	maxLen int64

	proc  *cellProc
	scrub *report.Scrubber
	enc   *recEncoder

	task      db.ReportTask
	graph     db.ReportGraph
	nodeIdx   map[int64]int
	nodeStats map[int64]db.ReportNodeActivity
	findings  []db.DBFinding
	lineages  []report.Lineage
	retests   []db.FindingRetest
	sums      map[int64]db.ReportRetestSummary
	creds     []db.ReportCredential
	assets    map[string]int

	intentSet     map[int64]bool
	intentSummary map[int64]string
	findingByNode map[int64]int64

	refs         map[int64][]stepRef
	refsExpected int
	refsSeen     int
	emptyText    report.Text

	steps, repro *extSorter
	files        map[string]*stagedFile
	stats        reportBuildStats
}

// reportResult is what a finished build leaves in the staging directory.
type reportResult struct {
	zipPath string
	members []string
	sizes   map[string]int64
	sums    map[string]string
	stats   reportBuildStats
}

func newReportBuilder(ctx context.Context, dir, mode string) *reportBuilder {
	return &reportBuilder{ctx: ctx, dir: dir, mode: mode, maxLen: reportExportMaxBytes, budget: &sizeBudget{max: reportExportMaxBytes},
		enc: newRecEncoder(), files: map[string]*stagedFile{}, intentSet: map[int64]bool{}, intentSummary: map[int64]string{},
		findingByNode: map[int64]int64{}, refs: map[int64][]stepRef{}}
}

func (b *reportBuilder) hook(point string) error { return reportHook(point) }

// build runs the whole export for one task. The snapshot is closed before the files are completed,
// packed and validated.
func (b *reportBuilder) build(pg *db.DB, taskID int64, envKey, envProxy string) (res *reportResult, err error) {
	snap, err := pg.BeginReportSnapshot(b.ctx, taskID, reportExportDeadline)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cerr := snap.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
	}()
	b.task = snap.Task()
	if err := b.readSnapshot(snap, envKey, envProxy); err != nil {
		return nil, err
	}
	b.steps = newExtSorter(b.dir, reportSortChunkBytes)
	b.repro = newExtSorter(b.dir, reportSortChunkBytes)
	defer func() {
		err = errors.Join(err, b.steps.close(), b.repro.close())
		if err != nil {
			// a failed export leaves no open file behind; the directory is removed by the caller
			for _, f := range b.files {
				if !f.closed {
					f.closed = true
					err = errors.Join(err, f.f.Close())
				}
			}
		}
	}()

	if err := step("streams", b.streams(snap)); err != nil {
		return nil, err
	}
	// The transaction ends here, before anything is completed, packed or validated.
	if err := snap.Close(); err != nil {
		return nil, step("close snapshot", err)
	}
	if err := step("files", b.completeFiles()); err != nil {
		return nil, err
	}
	return b.pack()
}

// readSnapshot is the fixed read order: secrets, graph, aggregates, lineage.
func (b *reportBuilder) readSnapshot(snap *db.ReportSnapshot, envKey, envProxy string) error {
	if err := b.hook("snapshot"); err != nil {
		return err
	}
	// 1. what must be scrubbed
	src, err := snap.SecretSources(envKey, envProxy)
	if err != nil {
		return step("secrets", err)
	}
	rs := report.SecretSources{LLMAPIKeys: src.LLMAPIKeys, EnvAPIKey: src.EnvAPIKey, EnvProxy: src.EnvProxy, LLMProxies: src.LLMProxies}
	for _, c := range src.Credentials {
		rs.Credentials = append(rs.Credentials, report.CredentialSecret{ID: c.ID, Domain: c.Domain, Username: c.Username, Password: c.Password})
	}
	sb := report.NewScrubberBuilder(rs)
	if err := snap.ForEachHarvestRow(func(r db.ReportHarvestRow) error {
		sb.Harvest(report.ActivityRow{Kind: r.Kind, Tool: r.Tool, Detail: r.Detail})
		return b.ctx.Err()
	}); err != nil {
		return step("secrets", err)
	}
	if b.scrub, err = sb.Build(); err != nil {
		return step("secrets", err)
	}
	b.proc = newCellProc(b.scrub)
	b.emptyText = b.proc.w.Text("")

	// 2. graph
	if b.graph, err = snap.Graph(); err != nil {
		return step("graph", err)
	}
	b.nodeIdx = make(map[int64]int, len(b.graph.Nodes))
	for i, n := range b.graph.Nodes {
		b.nodeIdx[n.ID] = i
	}
	// 3. aggregates
	if b.findings, err = snap.Findings(); err != nil {
		return step("findings", err)
	}
	if b.retests, err = snap.Retests(); err != nil {
		return step("retests", err)
	}
	if b.sums, err = snap.RetestSummaries(); err != nil {
		return step("retests", err)
	}
	if b.creds, err = snap.Credentials(); err != nil {
		return step("credentials", err)
	}
	if b.assets, err = snap.AssetCountsByType(); err != nil {
		return step("assets", err)
	}
	if b.nodeStats, err = snap.ActivityNodeStats(); err != nil {
		return step("node activity", err)
	}
	// 3b. lineage: first to learn the intents, then with their narrow activity rows
	nodes, edges := b.graph.DBNodes(), b.graph.DBEdges()
	first, err := report.Resolve(b.findings, nodes, edges, nil)
	if err != nil {
		return step("lineage", err)
	}
	for _, l := range first {
		for _, n := range l.Nodes {
			if n.Kind == db.KindIntent {
				b.intentSet[n.NodeID] = true
			}
		}
	}
	intents := make([]int64, 0, len(b.intentSet))
	for id := range b.intentSet {
		intents = append(intents, id)
	}
	sort.Slice(intents, func(i, j int) bool { return intents[i] < intents[j] })
	narrow, err := snap.NarrowActivity(intents)
	if err != nil {
		return step("narrow activity", err)
	}
	if b.lineages, err = report.Resolve(b.findings, nodes, edges, narrow); err != nil {
		return step("lineage", err)
	}
	for _, f := range b.findings {
		if f.NodeID != nil {
			if cur, ok := b.findingByNode[*f.NodeID]; !ok || f.ID < cur {
				b.findingByNode[*f.NodeID] = f.ID
			}
		}
	}
	for fi, l := range b.lineages {
		for idx, st := range l.Steps {
			b.refs[st.Activity.ID] = append(b.refs[st.Activity.ID], stepRef{fi: fi, idx: idx})
			b.refsExpected++
		}
	}
	return nil
}

func (b *reportBuilder) open(name, cols string) (*stagedFile, error) {
	f, err := createStagedFile(b.dir, name, b.budget)
	if err != nil {
		return nil, err
	}
	b.files[name] = f
	if err := f.header(cols); err != nil {
		return nil, err
	}
	return f, nil
}

// streams writes the files that come from the wide reads: node payloads, then activity.
func (b *reportBuilder) streams(snap *db.ReportSnapshot) error {
	nodes, err := b.open("graph_nodes.csv", colsNodes)
	if err != nil {
		return err
	}
	if err := snap.ForEachNodePayload(func(id int64, payload string) error { return b.nodeRow(nodes, id, payload) }); err != nil {
		return err
	}
	if b.mode == reportActivityNone {
		return nil
	}
	act, err := b.open("activity.csv", colsActivity)
	if err != nil {
		return err
	}
	set, intents := db.ReportActivityLinked, make([]int64, 0, len(b.intentSet))
	for id := range b.intentSet {
		intents = append(intents, id)
	}
	sort.Slice(intents, func(i, j int) bool { return intents[i] < intents[j] })
	if b.mode == reportActivityFull {
		set, intents = db.ReportActivityFull, nil
	}
	if err := snap.ForEachActivity(set, intents, func(a db.Activity) error { return b.activityRow(act, a) }); err != nil {
		return err
	}
	if b.refsSeen != b.refsExpected {
		return fmt.Errorf("%w: the activity stream delivered %d of the %d step rows of the lineages", errStepCountMismatch, b.refsSeen, b.refsExpected)
	}
	return b.proc.failed()
}

func (b *reportBuilder) nodeRow(f *stagedFile, id int64, payload string) error {
	if err := b.ctx.Err(); err != nil {
		return err
	}
	i, ok := b.nodeIdx[id]
	if !ok {
		return fmt.Errorf("node %d of the payload stream is not in the graph", id)
	}
	n := b.graph.Nodes[i]
	summary := payloadSummary(payload)
	if b.intentSet[id] {
		b.intentSummary[id] = summary
	}
	st := b.nodeStats[id]
	p := b.proc
	cells := []report.Cell{report.Int(id), p.str(n.Kind), p.str(n.State), report.Int(int64(n.Priority)), p.str(n.Origin), p.str(n.Owner),
		p.str(n.BlockedReason), p.str(n.DeleteReason), report.Time(n.CreatedAt), report.Time(n.UpdatedAt), ptrTimeCell(n.CompletedAt), p.str(summary)}
	cells = append(cells, p.long(payload)...)
	cells = append(cells, p.list(reportIDStrings(n.Anchors)), idCell(b.findingByNode[id]), report.Int(int64(st.Rows)), idCell(st.FirstID), idCell(st.LastID))
	return f.row(cells...)
}

// payloadSummary is the summary text of a node payload; a payload without one has none.
func payloadSummary(payload string) string {
	var p struct {
		Summary json.RawMessage `json:"summary"`
	}
	if json.Unmarshal([]byte(payload), &p) != nil {
		return ""
	}
	var s string
	if json.Unmarshal(p.Summary, &s) != nil {
		return ""
	}
	return s
}

func firstRunesOf(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// activityRow writes one activity row and the step rows it belongs to.
func (b *reportBuilder) activityRow(f *stagedFile, a db.Activity) error {
	if err := b.hook("activity_row"); err != nil {
		return err
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	if a.NodeID == nil {
		return errors.New("an activity row without a node is in the exported set")
	}
	row, err := b.scrub.Row(report.ActivityRow{Kind: a.Kind, Tool: a.Tool, Summary: a.Summary, Detail: a.Detail})
	if err != nil {
		return err
	}
	b.stats.ActivityRows++
	p := b.proc
	nodeKind := ""
	if i, ok := b.nodeIdx[*a.NodeID]; ok {
		nodeKind = b.graph.Nodes[i].Kind
	}
	// the payload goes through the string pipeline once; the step rows reuse the result
	detail := p.w.Text(row.Detail)
	p.again(detail)
	cells := []report.Cell{report.Int(a.ID), report.Time(a.CreatedAt), ptrIDCell(a.NodeID), p.str(nodeKind), p.str(a.Worker), ptrIntCell(a.MainSeg),
		p.str(a.Kind), p.str(a.Tool), p.str(a.ToolUseID), report.Bool(a.IsError), p.str(row.Summary)}
	cells = append(cells, longCells(detail)...)
	cells = append(cells, p.str(string(a.Metadata)), ptrIntCell(a.InputTokens), ptrIntCell(a.OutputTokens), ptrIntCell(a.CacheReadTokens), ptrIntCell(a.CacheWriteTokens))
	if err := f.row(cells...); err != nil {
		return err
	}
	refs := b.refs[a.ID]
	if len(refs) == 0 {
		return nil
	}
	b.refsSeen += len(refs)
	return b.stepRows(a, row, detail, refs)
}

// stepRows emits the step records of one activity row for every finding whose lineage holds it.
func (b *reportBuilder) stepRows(a db.Activity, row report.ActivityRow, detail report.Text, refs []stepRef) error {
	p := b.proc
	var cmd, excerpt report.Text
	switch a.Kind {
	case "tool_use":
		cmd = detail
	case "tool_result":
		excerpt = p.w.Text(firstRunesOf(row.Detail, resultExcerptRunes))
		cmd = b.emptyText
	default:
		return fmt.Errorf("%w: a step row of kind %q", errUnexpectedStepKind, a.Kind)
	}
	for _, r := range refs {
		f, lin := b.findings[r.fi], b.lineages[r.fi]
		st := lin.Steps[r.idx]
		seq := int64(r.idx + 1)
		p.again(cmd)
		rec, err := b.enc.fields(append([]report.Cell{report.Int(f.ID), report.Int(seq), report.Int(st.IntentNodeID), report.Int(int64(st.Depth)),
			p.str(st.Role), report.Int(a.ID), report.Time(a.CreatedAt), p.str(a.Worker), p.str(a.Kind), p.str(a.Tool), p.str(a.ToolUseID),
			idCell(st.PairedActivityID), report.Bool(a.IsError), p.str(st.Phase)}, longCells(cmd)...)...)
		if err != nil {
			return err
		}
		rec = append(rec, '\r', '\n')
		if err := b.budget.add(len(rec)); err != nil {
			return err
		}
		if err := b.steps.add(f.ID, seq, 0, rec); err != nil {
			return err
		}

		switch a.Kind {
		case "tool_use":
			prefix, err := b.enc.fields(append(b.findingCells(f, b.sums[f.ID]), report.Int(seq), p.str(st.Phase), report.Int(st.IntentNodeID),
				p.str(b.intentSummary[st.IntentNodeID]), report.Int(int64(st.Depth)), report.Int(a.ID), report.Time(a.CreatedAt), p.str(a.Tool),
				report.Bool(a.IsError))...)
			if err != nil {
				return err
			}
			// the command columns follow the step columns
			p.again(cmd)
			cmdFields, err := b.enc.fields(longCells(cmd)...)
			if err != nil {
				return err
			}
			rec := append(append(prefix, ','), cmdFields...)
			// the record ends with the (empty) result columns unless the result is folded in later
			if err := b.budget.add(len(rec) + 1 + len(emptyResultFields) + 2); err != nil {
				return err
			}
			if err := b.repro.add(int64(r.fi), seq, 0, rec); err != nil {
				return err
			}
		case "tool_result":
			if st.PairedActivityID == 0 {
				continue
			}
			use := sort.Search(len(lin.Steps), func(i int) bool { return lin.Steps[i].Activity.ID >= st.PairedActivityID })
			if use >= len(lin.Steps) || lin.Steps[use].Activity.ID != st.PairedActivityID || lin.Steps[use].Activity.Kind != "tool_use" ||
				lin.Steps[use].PairedActivityID != a.ID {
				continue // a later result of the same call: only the first one is folded in
			}
			p.again(excerpt)
			suffix, err := b.enc.fields(report.Int(a.ID), report.Bool(a.IsError), excerpt.Cell)
			if err != nil {
				return err
			}
			if err := b.budget.add(len(suffix) - len(emptyResultFields)); err != nil {
				return err
			}
			if err := b.repro.add(int64(r.fi), int64(use+1), 1, suffix); err != nil {
				return err
			}
		}
	}
	return nil
}

// emptyResultFields is the encoding of the three empty result columns of a reproduction row.
const emptyResultFields = ",,"

// findingCells are the finding columns that start a reproduction row.
func (b *reportBuilder) findingCells(f db.DBFinding, sum db.ReportRetestSummary) []report.Cell {
	p := b.proc
	var verdict string
	var finished *time.Time
	if sum.Count > 0 {
		verdict, finished = sum.Latest.Verdict, sum.Latest.FinishedAt
	}
	return []report.Cell{report.Int(f.ID), p.str(f.Severity), p.str(f.Status), p.str(findingTitle(f)), p.str(verdict), ptrTimeCell(finished)}
}

func findingTitle(f db.DBFinding) string {
	switch {
	case f.Name != "":
		return f.Name
	case f.VulnClass != "":
		return f.VulnClass
	}
	return "Uncategorized"
}

// completeFiles writes the files that need no wide read, merges the step records into their files and
// closes everything.
func (b *reportBuilder) completeFiles() error {
	if err := b.proc.failed(); err != nil {
		return err
	}
	if err := b.writeTask(); err != nil {
		return step("task.csv", err)
	}
	if err := b.writeRetests(); err != nil {
		return step("retests.csv", err)
	}
	if err := b.writeDependencies(); err != nil {
		return step("finding_dependencies.csv", err)
	}
	if err := b.writeEdges(); err != nil {
		return step("graph_edges.csv", err)
	}
	if err := b.writeCredentials(); err != nil {
		return step("credentials.csv", err)
	}
	if b.mode != reportActivityNone {
		if err := b.writePlaceholders(); err != nil {
			return step("reproduction.csv", err)
		}
		if err := b.mergeSteps(); err != nil {
			return step("finding_steps.csv", err)
		}
		if err := b.mergeReproduction(); err != nil {
			return step("reproduction.csv", err)
		}
	}
	if err := b.writeFindings(); err != nil {
		return step("findings.csv", err)
	}
	if err := b.proc.failed(); err != nil {
		return err
	}
	b.stats.SortChunks = 0
	if b.steps != nil {
		b.stats.SortChunks += b.steps.chunkCount() + b.repro.chunkCount()
	}
	for _, name := range reportMembers[1:] {
		if f, ok := b.files[name]; ok {
			if err := f.finish(); err != nil {
				return step(name, err)
			}
		}
	}
	return nil
}

func (b *reportBuilder) writeTask() error {
	f, err := b.open("task.csv", colsTask)
	if err != nil {
		return err
	}
	t, p := b.task, b.proc
	cells := []report.Cell{report.Int(t.ID), p.str(t.Name), ptrIDCell(t.CategoryID), p.str(t.Status), ptrIDCell(t.CompanyID), p.str(t.ParentRef),
		report.Time(t.CreatedAt), ptrTimeCell(t.FirstRunAt), ptrTimeCell(t.DeadlineAt), ptrTimeCell(t.CompletedAt), report.Time(t.UpdatedAt),
		report.Int(int64(t.TimeoutSeconds)), report.Int(t.ExplorationID), p.str(t.ExplorationStatus), report.Int(t.RoundNo)}
	cells = append(cells, p.long(t.Description)...)
	cells = append(cells, p.long(t.Goal)...)
	cells = append(cells, p.list(reportIDStrings(t.SourceTaskIDs)))
	return f.row(cells...)
}

func (b *reportBuilder) writeRetests() error {
	f, err := b.open("retests.csv", colsRetests)
	if err != nil {
		return err
	}
	p := b.proc
	for _, r := range b.retests {
		duration := emptyCell
		if r.StartedAt != nil && r.FinishedAt != nil {
			duration = report.Int(r.FinishedAt.Sub(*r.StartedAt).Milliseconds())
		}
		cells := []report.Cell{report.Int(r.ID), report.Int(r.FindingID), ptrIDCell(r.ConversationID), p.str(r.Status), p.str(r.Verdict),
			report.Time(r.CreatedAt), ptrTimeCell(r.StartedAt), ptrTimeCell(r.FinishedAt), duration, p.str(r.Notes), p.str(r.Error)}
		cells = append(cells, p.long(r.Summary)...)
		cells = append(cells, p.long(r.Evidence)...)
		if err := f.row(cells...); err != nil {
			return err
		}
	}
	return nil
}

func (b *reportBuilder) writeDependencies() error {
	f, err := b.open("finding_dependencies.csv", colsDependencies)
	if err != nil {
		return err
	}
	p := b.proc
	order := make([]int, len(b.findings))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return b.findings[order[i]].ID < b.findings[order[j]].ID })
	for _, fi := range order {
		for _, n := range b.lineages[fi].Nodes {
			if err := f.row(report.Int(b.findings[fi].ID), report.Int(n.NodeID), report.Int(int64(n.Depth)), p.str(n.Role), p.str(n.ViaRel),
				idCell(n.FromNodeID), p.str(n.Kind), p.str(n.State)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *reportBuilder) writeEdges() error {
	f, err := b.open("graph_edges.csv", colsEdges)
	if err != nil {
		return err
	}
	for _, e := range b.graph.Edges {
		if err := f.row(report.Int(e.From), b.proc.str(e.Rel), report.Int(e.To), report.Time(e.CreatedAt)); err != nil {
			return err
		}
	}
	return nil
}

func (b *reportBuilder) writeCredentials() error {
	f, err := b.open("credentials.csv", colsCredentials)
	if err != nil {
		return err
	}
	p := b.proc
	for _, c := range b.creds {
		if err := f.row(report.Int(c.ID), p.str(c.Domain), p.str(c.Username), p.str(c.Source), p.str(c.Note), report.Time(c.CreatedAt),
			report.Time(c.UpdatedAt), report.Bool(c.PasswordPresent), report.Int(int64(c.PasswordLen)), report.Bool(c.PasswordLen >= 8)); err != nil {
			return err
		}
	}
	return nil
}

func (b *reportBuilder) writeFindings() error {
	f, err := b.open("findings.csv", colsFindings)
	if err != nil {
		return err
	}
	p := b.proc
	for fi, fd := range b.findings {
		lin := b.lineages[fi]
		sum := b.sums[fd.ID]
		intents := 0
		for _, n := range lin.Nodes {
			if n.Kind == db.KindIntent {
				intents++
			}
		}
		cells := []report.Cell{report.Int(fd.ID), ptrIDCell(fd.TaskID), ptrIDCell(fd.NodeID), p.str(fd.Severity), p.str(fd.Status), p.str(fd.Worker),
			report.Time(fd.CreatedAt), report.Int(fd.EvidenceVersion), report.Int(fd.ReportEvidenceVersion), p.str(fd.VulnClass), p.str(fd.Name),
			p.str(fd.TicketID), p.str(findingTitle(fd)), report.Bool(fd.Report != "" && fd.EvidenceVersion != fd.ReportEvidenceVersion),
			p.list(reportIDStrings(fd.AssetIDs)), report.Int(int64(len(fd.AssetIDs))), report.Int(int64(fd.TrafficCount)), p.str(fd.Summary)}
		cells = append(cells, p.long(fd.Evidence)...)
		cells = append(cells, p.long(fd.Report)...)
		cells = append(cells, p.str(lin.DependencyStatus), p.list(reportIDStrings(lin.ProducingIntentIDs)), report.Int(int64(len(lin.Nodes))),
			report.Int(int64(intents)), report.Bool(lin.Truncated), report.Int(int64(len(lin.Steps))), idCell(lin.AnchorActivityID), p.str(lin.AnchorMethod),
			p.list(reportIDStrings(lin.FollowupIntentIDs)), p.list(reportIDStrings(lin.ProvedGoalNodeIDs)), report.Int(int64(sum.Count)))
		if sum.Count > 0 {
			l := sum.Latest
			cells = append(cells, report.Int(l.ID), p.str(l.Status), p.str(l.Verdict), report.Time(l.CreatedAt), ptrTimeCell(l.StartedAt), ptrTimeCell(l.FinishedAt))
		} else {
			cells = append(cells, emptyCell, emptyCell, emptyCell, report.Time(time.Time{}), report.Time(time.Time{}), report.Time(time.Time{}))
		}
		if c := sum.LatestCompleted; c != nil {
			cells = append(cells, report.Int(c.ID), p.str(c.Verdict), ptrTimeCell(c.FinishedAt))
		} else {
			cells = append(cells, emptyCell, emptyCell, report.Time(time.Time{}))
		}
		if err := f.row(cells...); err != nil {
			return err
		}
	}
	return nil
}

// writePlaceholders queues one reproduction row for every finding that has no tool_use step, so that
// every finding is visible in the file.
func (b *reportBuilder) writePlaceholders() error {
	for fi, fd := range b.findings {
		uses := 0
		for _, st := range b.lineages[fi].Steps {
			if st.Activity.Kind == "tool_use" {
				uses++
			}
		}
		if uses > 0 {
			continue
		}
		cells := append(b.findingCells(fd, b.sums[fd.ID]), emptyCell, emptyCell, emptyCell, emptyCell, emptyCell, emptyCell,
			report.Time(time.Time{}), emptyCell, emptyCell, emptyCell, emptyCell, emptyCell, emptyCell)
		rec, err := b.enc.fields(cells...)
		if err != nil {
			return err
		}
		if err := b.budget.add(len(rec) + 1 + len(emptyResultFields) + 2); err != nil {
			return err
		}
		if err := b.repro.add(int64(fi), 0, 0, rec); err != nil {
			return err
		}
	}
	return nil
}

func (b *reportBuilder) mergeSteps() error {
	f, err := createStagedFile(b.dir, "finding_steps.csv", nil)
	if err != nil {
		return err
	}
	b.files["finding_steps.csv"] = f
	if err := f.header(colsSteps); err != nil {
		return err
	}
	if err := f.csv.Flush(); err != nil {
		return err
	}
	return b.steps.each(func(_, _ int64, _ byte, data []byte) error {
		f.rows++
		return f.raw(data)
	})
}

// mergeReproduction writes reproduction.csv: each tool_use record, joined to the result record that
// follows it in key order, or to the empty result columns.
func (b *reportBuilder) mergeReproduction() error {
	f, err := createStagedFile(b.dir, "reproduction.csv", nil)
	if err != nil {
		return err
	}
	b.files["reproduction.csv"] = f
	if err := f.header(colsReproduction); err != nil {
		return err
	}
	if err := f.csv.Flush(); err != nil {
		return err
	}
	var pending []byte
	var pk1, pk2 int64
	havePending := false
	emit := func(suffix string) error {
		line := append(append(append(pending, ','), suffix...), '\r', '\n')
		havePending = false
		f.rows++
		return f.raw(line)
	}
	if err := b.repro.each(func(k1, k2 int64, part byte, data []byte) error {
		if part == 0 {
			if havePending {
				if err := emit(emptyResultFields); err != nil {
					return err
				}
			}
			pending, pk1, pk2, havePending = append(pending[:0], data...), k1, k2, true
			return nil
		}
		if !havePending || pk1 != k1 || pk2 != k2 {
			return fmt.Errorf("%w: a result record of finding %d step %d has no tool_use record", errOrphanToolResult, k1, k2)
		}
		return emit(string(data))
	}); err != nil {
		return err
	}
	if havePending {
		return emit(emptyResultFields)
	}
	return nil
}

type manifestFile struct {
	Rows   int    `json:"rows"`
	SHA256 string `json:"sha256"`
}

type reportManifest struct {
	SchemaVersion int    `json:"schema_version"`
	Release       string `json:"release"`
	GeneratedAt   string `json:"generated_at"`
	ArtexVersion  string `json:"artex_version"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	Parameters    struct {
		Activity string `json:"activity"`
	} `json:"parameters"`
	Limits struct {
		MaxBundleBytes         int64 `json:"max_bundle_bytes"`
		CellCapUTF16           int   `json:"cell_cap_utf16"`
		LineageMaxDepth        int   `json:"lineage_max_depth"`
		LineageMaxNodes        int   `json:"lineage_max_nodes"`
		RequestDeadlineSeconds int64 `json:"request_deadline_seconds"`
	} `json:"limits"`
	TimeZone                      string                  `json:"time_zone"`
	FormulaGuard                  string                  `json:"formula_guard"`
	ListJoiner                    string                  `json:"list_joiner"`
	Classification                string                  `json:"classification"`
	Files                         map[string]manifestFile `json:"files"`
	AssetCountsByType             map[string]int          `json:"asset_counts_by_type"`
	TruncatedCells                int                     `json:"truncated_cells"`
	GuardedCells                  int                     `json:"guarded_cells"`
	Sidecars                      int                     `json:"sidecars"`
	SidecarsCut                   int                     `json:"sidecars_cut"`
	LineageTruncatedFindings      int                     `json:"lineage_truncated_findings"`
	FindingsWithoutSteps          int                     `json:"findings_without_steps"`
	FindingsWithoutNode           int                     `json:"findings_without_node"`
	FindingNodesWithoutFindingRow int                     `json:"finding_nodes_without_finding_row"`
	ShortSecretsNotScrubbed       int                     `json:"short_secrets_not_scrubbed"`
	UnparseableProxyURLs          int                     `json:"unparseable_proxy_urls"`
	OmittedPayloads               map[string]int          `json:"omitted_payloads"`
	Notes                         []string                `json:"notes"`
}

func (b *reportBuilder) manifest() reportManifest {
	m := reportManifest{SchemaVersion: 1, Release: "r1", GeneratedAt: time.Now().UTC().Format(time.RFC3339), ArtexVersion: BuildVersion,
		TaskID: b.task.ID, ExplorationID: b.task.ExplorationID, TimeZone: "UTC", FormulaGuard: "apostrophe-prefix, also after ';'",
		ListJoiner: report.CSVListJoiner, Classification: reportClassification, Files: map[string]manifestFile{},
		AssetCountsByType: b.assets, TruncatedCells: b.proc.truncated, GuardedCells: b.proc.guarded, Notes: reportNotes}
	m.Parameters.Activity = b.mode
	m.Limits.MaxBundleBytes = b.maxLen
	m.Limits.CellCapUTF16 = reportCellCap
	m.Limits.LineageMaxDepth, m.Limits.LineageMaxNodes = report.LineageMaxDepth, report.LineageMaxNodes
	m.Limits.RequestDeadlineSeconds = int64(reportExportDeadline / time.Second)
	for name, f := range b.files {
		m.Files[name] = manifestFile{Rows: f.rows, SHA256: f.sum()}
	}
	if m.AssetCountsByType == nil {
		m.AssetCountsByType = map[string]int{}
	}
	referenced := map[int64]bool{}
	for fi, f := range b.findings {
		if f.NodeID != nil {
			referenced[*f.NodeID] = true
		}
		l := b.lineages[fi]
		if l.Truncated {
			m.LineageTruncatedFindings++
		}
		if len(l.Steps) == 0 {
			m.FindingsWithoutSteps++
		}
		if l.DependencyStatus == report.DependencyNoNode || l.DependencyStatus == report.DependencyNodeMissing {
			m.FindingsWithoutNode++
		}
	}
	for _, n := range b.graph.Nodes {
		if n.Kind == db.KindFinding && !referenced[n.ID] {
			m.FindingNodesWithoutFindingRow++
		}
	}
	st := b.scrub.Stats()
	m.ShortSecretsNotScrubbed = st.ShortSecretsNotScrubbed
	m.UnparseableProxyURLs = st.UnparseableProxyURLs
	m.OmittedPayloads = st.OmittedPayloads
	return m
}

// pack writes the manifest, checks the size limit on the real file sizes and builds the ZIP.
func (b *reportBuilder) pack() (*reportResult, error) {
	m := b.manifest()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, step("manifest", err)
	}
	raw := buf.Bytes()
	mf, err := createStagedFile(b.dir, "manifest.json", nil)
	if err != nil {
		return nil, step("manifest", err)
	}
	b.files["manifest.json"] = mf
	if _, err := mf.Write(raw); err != nil {
		return nil, step("manifest", err)
	}
	if err := mf.finishPlain(); err != nil {
		return nil, step("manifest", err)
	}

	res := &reportResult{zipPath: filepath.Join(b.dir, "bundle.zip"), sizes: map[string]int64{}, sums: map[string]string{}}
	var total int64
	for _, name := range reportMembers {
		f, ok := b.files[name]
		if !ok {
			continue
		}
		res.members = append(res.members, name)
		res.sizes[name], res.sums[name] = f.size, f.sum()
		total += f.size
	}
	if total > b.maxLen {
		return nil, errReportTooLarge
	}
	b.stats.Findings, b.stats.Bytes = len(b.findings), total
	res.stats = b.stats
	if err := step("zip", b.writeZip(res)); err != nil {
		return nil, err
	}
	return res, nil
}

func (b *reportBuilder) writeZip(res *reportResult) (err error) {
	out, err := os.OpenFile(res.zipPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create the archive: %w", err)
	}
	defer func() {
		if cerr := out.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close the archive: %w", cerr)
		}
	}()
	zw := zip.NewWriter(out)
	now := time.Now().UTC()
	for _, name := range res.members {
		if err := b.ctx.Err(); err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
		if err != nil {
			return err
		}
		src, err := os.Open(filepath.Join(b.dir, name))
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(w, src)
		if cerr := src.Close(); cerr != nil && copyErr == nil {
			copyErr = cerr
		}
		if copyErr != nil {
			return copyErr
		}
	}
	return zw.Close()
}

// parseReportActivity validates the query: only activity=linked|full|none, given once, is accepted.
func parseReportActivity(q map[string][]string) (string, bool) {
	for k := range q {
		if k != "activity" {
			return "", false
		}
	}
	v, ok := q["activity"]
	if !ok {
		return reportActivityLinked, true
	}
	if len(v) != 1 {
		return "", false
	}
	switch v[0] {
	case reportActivityLinked, reportActivityFull, reportActivityNone:
		return v[0], true
	}
	return "", false
}
