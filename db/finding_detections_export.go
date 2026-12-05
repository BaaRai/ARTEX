package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkilijanek/artex/detect"
)

// Reports, exports and task archives of detections (issue #93). This file is the one place besides the layer of
// finding_detections.go that carries detection data out of the database: the HTTP handlers of the reports and
// exports and the task archive job call it, no agent or tool does (TestDetectionNoAgentOrToolFileTouchesTheTables,
// TestReportAndExportsAreNotReadByAgents).

// ---- reports and exports ----------------------------------------------------------------------------------------

// DetectionRuleExport is one rule as a report or export shows it. It is built field by field and is not
// DetectionRule: validation_detail (which can hold sample rows when an operator switched them on) is never part of
// it, so a report carries counts and the rule only (issue #93, point 3).
type DetectionRuleExport struct {
	ID               int64                 `json:"id"`
	ParentID         *int64                `json:"parent_id"`
	Stage            string                `json:"stage"`
	Format           string                `json:"format"`
	DataSource       string                `json:"data_source"`
	Technology       string                `json:"technology"`
	AttackTechniques []string              `json:"attack_techniques"`
	Title            string                `json:"title"`
	Body             string                `json:"body"`
	Coverage         string                `json:"coverage"`
	Validation       string                `json:"validation"`
	PositiveHits     *int                  `json:"positive_hits"`
	BaselineHits     *int                  `json:"baseline_hits"`
	Variants         []DetectionRuleExport `json:"variants,omitempty"`
}

// NativeVariant reports whether the rule is a native variant of a Sigma rule: stored unvalidated, never checked
// against telemetry (issue #96). Every view says so next to it.
func (r DetectionRuleExport) NativeVariant() bool { return detect.IsNativeFormat(r.Format) }

// DetectionExport is the latest run of a finding with its rules, as the reports and exports show it: the same run
// the findings lists summarise (the latest run that is not a tombstone supersedes earlier ones). Rules are the run's
// root rules; native variants hang under them.
type DetectionExport struct {
	RunID       int64                 `json:"run_id"`
	Path        string                `json:"path"`
	TriggerKind string                `json:"trigger_kind"`
	Status      string                `json:"status"`
	Outcome     string                `json:"outcome"`
	CreatedAt   time.Time             `json:"created_at"`
	FinishedAt  *time.Time            `json:"finished_at"`
	Rules       []DetectionRuleExport `json:"rules"`
}

// Active reports whether the run is still pending or running.
func (e *DetectionExport) Active() bool { return e.Status == "pending" || e.Status == "running" }

// DetectionCounts are the numbers of one finding's latest run. They count root rules only, like
// DetectionSummary, so a report cannot disagree with the badges of the application.
type DetectionCounts struct {
	RulesTotal   int
	Validated    int
	TelemetryGap int
	Techniques   []string // the ATT&CK techniques of the root rules, sorted, without repeats
}

// Counts returns the numbers of the run.
func (e *DetectionExport) Counts() DetectionCounts {
	var c DetectionCounts
	seen := map[string]bool{}
	for _, r := range e.Rules {
		c.RulesTotal++
		switch r.Validation {
		case detect.StateValidated:
			c.Validated++
		case detect.StateTelemetryGap:
			c.TelemetryGap++
		}
		for _, t := range r.AttackTechniques {
			if t != "" && !seen[t] {
				seen[t] = true
				c.Techniques = append(c.Techniques, t)
			}
		}
	}
	sort.Strings(c.Techniques)
	return c
}

// StatusLabel is the one-word state of the finding's detection as the CSV shows it: none, running (pending or
// running), failed (failed or stopped), or the outcome of a completed run (validated, partial, telemetry_gap,
// unvalidated, no_rules).
func (e *DetectionExport) StatusLabel() string {
	if e == nil {
		return "none"
	}
	switch e.Status {
	case "pending", "running":
		return "running"
	case "failed", "stopped":
		return "failed"
	}
	if e.Outcome == "" {
		return "completed"
	}
	return e.Outcome
}

// DetectionExportsForFindings returns the latest run of every given finding that has one, with its rules, in two
// queries however many findings there are. A finding without a run is absent from the map. Rules are the run's own,
// so the rule list and the counts of one finding always come from one run.
func (d *DB) DetectionExportsForFindings(ctx context.Context, ids []int64) (map[int64]*DetectionExport, error) {
	out := map[int64]*DetectionExport{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `
		SELECT ids.fid, l.id, l.path, l.trigger_kind, l.status, l.outcome, l.created_at, l.finished_at
		FROM unnest($1::bigint[]) AS ids(fid)
		JOIN LATERAL (
			SELECT id, path, trigger_kind, status, outcome, created_at, finished_at
			FROM finding_detections
			WHERE finding_id = ids.fid AND deleted_at IS NULL
			ORDER BY id DESC LIMIT 1
		) l ON true`, ids)
	if err != nil {
		return nil, err
	}
	byRun := map[int64]*DetectionExport{}
	var runIDs []int64
	for rows.Next() {
		var fid int64
		e := &DetectionExport{Rules: []DetectionRuleExport{}}
		if err := rows.Scan(&fid, &e.RunID, &e.Path, &e.TriggerKind, &e.Status, &e.Outcome, &e.CreatedAt, &e.FinishedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out[fid] = e
		byRun[e.RunID] = e
		runIDs = append(runIDs, e.RunID)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(runIDs) == 0 {
		return out, nil
	}
	rules, err := d.QueryContext(ctx, `SELECT `+detectionRuleCols+` FROM detection_rules WHERE detection_id = ANY($1::bigint[]) ORDER BY id`, runIDs)
	if err != nil {
		return nil, err
	}
	defer rules.Close()
	// A variant follows its parent in id order (the parent is recorded first). Roots are located by run and
	// position, not by pointer: appending a later root may move the slice.
	type rootPos struct {
		run *DetectionExport
		idx int
	}
	roots := map[int64]rootPos{}
	var children []*DetectionRule
	for rules.Next() {
		r, err := scanDetectionRule(rules)
		if err != nil {
			return nil, err
		}
		if r.ParentID != nil {
			children = append(children, r)
			continue
		}
		e := byRun[r.DetectionID]
		e.Rules = append(e.Rules, exportRule(r))
		roots[r.ID] = rootPos{e, len(e.Rules) - 1}
	}
	if err := rules.Err(); err != nil {
		return nil, err
	}
	for _, c := range children {
		if p, ok := roots[*c.ParentID]; ok {
			p.run.Rules[p.idx].Variants = append(p.run.Rules[p.idx].Variants, exportRule(c))
		}
	}
	return out, nil
}

func exportRule(r *DetectionRule) DetectionRuleExport {
	return DetectionRuleExport{ID: r.ID, ParentID: r.ParentID, Stage: r.Stage, Format: r.Format, DataSource: r.DataSource,
		Technology: r.Technology, AttackTechniques: r.AttackTechniques, Title: r.Title, Body: r.Body, Coverage: r.Coverage,
		Validation: r.Validation, PositiveHits: r.PositiveHits, BaselineHits: r.BaselineHits}
}

// ---- task archives ------------------------------------------------------------------------------------------------

// Tables of the archive package that carry detections. They are written only for a task that has detection rows, so
// the package of a task without any is the package it always was.
const (
	archiveDetectionRuns  = "finding_detections"
	archiveDetectionRules = "detection_rules"
)

// archiveDetectionTables reads the detection rows of a task's findings for the archive snapshot, with the same
// transaction as the rest of it. Both tables are absent from the result when the task has no run (tombstones
// count: they hold the attempt numbers of automatic runs). Steps and query results are not carried: they are the
// run log and the cache of workspace queries, not results.
func archiveDetectionTables(tx *sql.Tx, taskID int64) (map[string]json.RawMessage, map[string]int64, error) {
	runs, nRuns, err := queryArchiveRows(tx, `SELECT d.* FROM finding_detections d JOIN findings f ON f.id=d.finding_id WHERE f.task_id=$1 ORDER BY d.finding_id,d.id`, taskID)
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot detection runs: %w", err)
	}
	if nRuns == 0 {
		return nil, nil, nil
	}
	rules, nRules, err := queryArchiveRows(tx, `SELECT r.* FROM detection_rules r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1 ORDER BY r.detection_id,r.id`, taskID)
	if err != nil {
		return nil, nil, fmt.Errorf("snapshot detection rules: %w", err)
	}
	return map[string]json.RawMessage{archiveDetectionRuns: runs, archiveDetectionRules: rules},
		map[string]int64{archiveDetectionRuns: nRuns, archiveDetectionRules: nRules}, nil
}

// taskHasActiveDetectionRuns reports whether a task's findings have a detection run that is pending or running. It
// is what the archive refuses to queue: the run would write into findings the purge deletes. q is the transaction
// that holds the task or its findings.
func taskHasActiveDetectionRuns(ctx context.Context, q detectionQuerier, taskID int64) (bool, error) {
	var has bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM finding_detections d JOIN findings f ON f.id=d.finding_id
		WHERE f.task_id=$1 AND d.status IN ('pending','running'))`, taskID).Scan(&has)
	return has, err
}

// checkDetectionsMatchSnapshot is the purge's last look at the detection rows, under the lock on the task's
// findings and before anything is deleted. The snapshot was taken in another transaction; a rule recorded or a run
// deleted since would be lost with the findings (or kept in the archive after the operator deleted it). It compares
// the ids and states of runs and the ids of rules with the snapshot's, and refuses on any difference. A run that
// is pending or running is refused as such.
func checkDetectionsMatchSnapshot(ctx context.Context, tx *sql.Tx, taskID int64, snapshot *TaskArchiveSnapshot) error {
	type runKey struct {
		id      int64
		status  string
		deleted bool
	}
	want := map[runKey]bool{}
	wantRules := map[int64]bool{}
	runRows, err := decodeArchiveRows(snapshot.Tables[archiveDetectionRuns])
	if err != nil {
		return fmt.Errorf("decode archived detection runs: %w", err)
	}
	for i, row := range runRows {
		id, ok := jsonInt64(row["id"])
		status, _ := row["status"].(string)
		if !ok {
			return fmt.Errorf("archived detection run row %d has no id", i)
		}
		want[runKey{id, status, row["deleted_at"] != nil}] = true
	}
	ruleRows, err := decodeArchiveRows(snapshot.Tables[archiveDetectionRules])
	if err != nil {
		return fmt.Errorf("decode archived detection rules: %w", err)
	}
	for i, row := range ruleRows {
		id, ok := jsonInt64(row["id"])
		if !ok {
			return fmt.Errorf("archived detection rule row %d has no id", i)
		}
		wantRules[id] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.status, d.deleted_at IS NOT NULL FROM finding_detections d
		JOIN findings f ON f.id=d.finding_id WHERE f.task_id=$1`, taskID)
	if err != nil {
		return err
	}
	got := map[runKey]bool{}
	for rows.Next() {
		var k runKey
		if err := rows.Scan(&k.id, &k.status, &k.deleted); err != nil {
			rows.Close()
			return err
		}
		if k.status == "pending" || k.status == "running" {
			rows.Close()
			return ErrTaskArchiveDetectionActive
		}
		got[k] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(got) != len(want) {
		return ErrTaskArchiveDetectionsChanged
	}
	for k := range got {
		if !want[k] {
			return ErrTaskArchiveDetectionsChanged
		}
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM detection_rules r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1`, taskID).Scan(&n); err != nil {
		return err
	}
	if n != len(wantRules) {
		return ErrTaskArchiveDetectionsChanged
	}
	rr, err := tx.QueryContext(ctx, `SELECT r.id FROM detection_rules r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1`, taskID)
	if err != nil {
		return err
	}
	defer rr.Close()
	for rr.Next() {
		var id int64
		if err := rr.Scan(&id); err != nil {
			return err
		}
		if !wantRules[id] {
			return ErrTaskArchiveDetectionsChanged
		}
	}
	return rr.Err()
}

// archiveEndCodeActive is the end code of a run that was still pending or running when its archive was written
// (the queueing refuses such a task, so this is a package from elsewhere or a tampered one).
const archiveEndCodeActive = "archived_active"

// restoreFindingDetectionsTx re-inserts the detection runs and rules of an archived task. It runs after the
// findings insert, in the restore transaction, so any error rolls the whole restore back. Like the comments, it is
// not part of the insertArchiveRows allowlist:
//
//  1. No rows (or no key): nothing to do. Every package written before this release restores no detections.
//  2. Rows in a package older than format 4 are rejected: an older release does not write them, and a package that
//     carries them was not written by a release this one understands.
//  3. Run ids, rule ids and the parent links are kept, as the findings keep theirs. That is safe for the same-instance
//     restore, the only kind supported: the ids were issued by this database's sequences and cannot be issued again.
//     A package from another instance collides on the primary key and fails the restore loudly. So the mapping
//     finding, run, rule, parent that an export showed is the one the restore gives back.
//  4. conversation_id is NULL on every run: conversations are not restored. A run that was pending or running
//     comes back stopped, with an end code and the finish time of the restore, and without its claim and queue
//     time. Every other run is restored as it was.
//  5. One set-based ownership check: every run belongs to a finding of the task being restored, and every rule to a
//     run of the package (the composite foreign keys also tie its finding to the run's). The per-finding and
//     per-run limits of the write path are applied, and a native variant is checked like a fresh write: a parent,
//     no validation, no hit counts, and a body that passes detect.CheckVariantBody.
//
// json_populate_recordset bypasses column defaults and inserts NULL for absent keys, so a missing key is filled
// from detectionRunDefaults and detectionRuleDefaults. Errors name the row index and never carry rule text.
func restoreFindingDetectionsTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	runs, err := decodeArchiveRows(snapshot.Tables[archiveDetectionRuns])
	if err != nil {
		return fmt.Errorf("decode archived detection runs: %w", err)
	}
	rules, err := decodeArchiveRows(snapshot.Tables[archiveDetectionRules])
	if err != nil {
		return fmt.Errorf("decode archived detection rules: %w", err)
	}
	if len(runs) == 0 && len(rules) == 0 {
		return nil
	}
	if snapshot.FormatVersion < TaskArchiveFormatDetections {
		return ErrTaskArchiveFormatMismatch
	}
	if len(runs) == 0 {
		return errors.New("archived detection rules without a run")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, row := range runs {
		applyArchiveDefaults(row, detectionRunDefaults)
		row["conversation_id"] = nil
		if s, _ := row["status"].(string); s == "pending" || s == "running" {
			row["claimed_at"], row["not_before"] = nil, nil
			row["status"] = "stopped"
			row["end_code"] = archiveEndCodeActive
			row["error"] = "the run was active when the task was archived"
			row["finished_at"] = now
		}
	}
	for _, row := range rules {
		applyArchiveDefaults(row, detectionRuleDefaults)
	}
	if err := validateArchivedDetections(runs, rules); err != nil {
		return err
	}
	rawRuns, err := json.Marshal(runs)
	if err != nil {
		return fmt.Errorf("encode archived detection runs: %w", err)
	}
	rawRules, err := json.Marshal(rules)
	if err != nil {
		return fmt.Errorf("encode archived detection rules: %w", err)
	}
	var foreign int
	if err := tx.QueryRow(`SELECT count(*) FROM json_populate_recordset(NULL::finding_detections,$1::json) d
WHERE NOT EXISTS (SELECT 1 FROM findings f WHERE f.id=d.finding_id AND f.task_id=$2)`, string(rawRuns), snapshot.TaskID).Scan(&foreign); err != nil {
		return sanitizeDetectionRestoreErr("check archived detection ownership", err)
	}
	if foreign != 0 {
		return fmt.Errorf("archived detection runs reference findings outside the archived task: %d rows", foreign)
	}
	res, err := tx.Exec(`INSERT INTO finding_detections SELECT * FROM json_populate_recordset(NULL::finding_detections,$1::json)`, string(rawRuns))
	if err != nil {
		return sanitizeDetectionRestoreErr("insert archived detection runs", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(runs)) {
		return fmt.Errorf("restored %d of %d archived detection runs (err=%v)", n, len(runs), err)
	}
	if len(rules) == 0 {
		return nil
	}
	res, err = tx.Exec(`INSERT INTO detection_rules SELECT * FROM json_populate_recordset(NULL::detection_rules,$1::json)`, string(rawRules))
	if err != nil {
		return sanitizeDetectionRestoreErr("insert archived detection rules", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(rules)) {
		return fmt.Errorf("restored %d of %d archived detection rules (err=%v)", n, len(rules), err)
	}
	return nil
}

// The defaults of the columns that have one, applied to a key a package lacks.
var (
	detectionRunDefaults = map[string]any{
		"trigger_kind": "manual", "auto_attempt": 0, "started_by_kind": "operator", "started_by_subject": "", "status": "pending",
		"phase": "generate", "attempts": 0, "queries_used": 0, "outcome": "", "end_code": "", "notes": "",
		"input_manifest": map[string]any{}, "stage_report": map[string]any{}, "summary": "", "error": "",
	}
	detectionRuleDefaults = map[string]any{
		"data_source": "", "technology": "", "attack_techniques": []any{}, "title": "", "coverage": "",
		"validation": "unvalidated", "validation_detail": map[string]any{},
	}
)

func applyArchiveDefaults(row map[string]any, defaults map[string]any) {
	for k, v := range defaults {
		if row[k] == nil {
			row[k] = v
		}
	}
}

// validateArchivedDetections applies the limits and the variant rules of the write path to the archived rows.
func validateArchivedDetections(runs, rules []map[string]any) error {
	runFinding := map[int64]int64{}
	perFinding := map[int64]int{}
	for i, row := range runs {
		id, ok := jsonInt64(row["id"])
		fid, fok := jsonInt64(row["finding_id"])
		if !ok || !fok || id <= 0 || fid <= 0 {
			return fmt.Errorf("archived detection run row %d: id or finding id is not a number", i)
		}
		if _, dup := runFinding[id]; dup {
			return fmt.Errorf("archived detection run row %d: duplicate run id", i)
		}
		runFinding[id] = fid
		if perFinding[fid]++; perFinding[fid] > MaxDetectionRunsPerFinding {
			return fmt.Errorf("archived detection runs exceed the per-finding limit (%d)", MaxDetectionRunsPerFinding)
		}
	}
	perRun := map[int64]int{}
	ruleRow := map[int64]map[string]any{}
	for i, row := range rules {
		id, ok := jsonInt64(row["id"])
		did, dok := jsonInt64(row["detection_id"])
		fid, fok := jsonInt64(row["finding_id"])
		if !ok || !dok || !fok || id <= 0 {
			return fmt.Errorf("archived detection rule row %d: id, run id or finding id is not a number", i)
		}
		if _, dup := ruleRow[id]; dup {
			return fmt.Errorf("archived detection rule row %d: duplicate rule id", i)
		}
		ruleRow[id] = row
		if f, known := runFinding[did]; !known || f != fid {
			return fmt.Errorf("archived detection rule row %d: its run is not in the package or belongs to another finding", i)
		}
		if perRun[did]++; perRun[did] > MaxDetectionRulesPerRun {
			return fmt.Errorf("archived detection rules exceed the per-run limit (%d)", MaxDetectionRulesPerRun)
		}
	}
	for i, row := range rules {
		format, _ := row["format"].(string)
		if !detect.IsNativeFormat(format) {
			continue
		}
		pid, ok := jsonInt64(row["parent_id"])
		parent := ruleRow[pid]
		did, _ := jsonInt64(row["detection_id"])
		if !ok || parent == nil {
			return fmt.Errorf("archived detection rule row %d: a native variant has no parent rule in the package", i)
		}
		if pd, _ := jsonInt64(parent["detection_id"]); pd != did {
			return fmt.Errorf("archived detection rule row %d: a native variant's parent belongs to another run", i)
		}
		if v, _ := row["validation"].(string); v != detect.StateUnvalidated {
			return fmt.Errorf("archived detection rule row %d: a native variant is not unvalidated", i)
		}
		if row["positive_hits"] != nil || row["baseline_hits"] != nil {
			return fmt.Errorf("archived detection rule row %d: a native variant has hit counts", i)
		}
		body, _ := row["body"].(string)
		if code := detect.CheckVariantBody(format, body); code != "" {
			return fmt.Errorf("archived detection rule row %d: native variant refused (%s)", i, code)
		}
	}
	return nil
}

// sanitizeDetectionRestoreErr reduces a driver error to the step, the SQLSTATE and the constraint name: the driver
// detail of a failed CHECK quotes the whole row, which holds rule text.
func sanitizeDetectionRestoreErr(step string, err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return fmt.Errorf("%s: %w", step, err)
	}
	return fmt.Errorf("%s: sqlstate %s constraint %q", step, pgErr.Code, pgErr.ConstraintName)
}
