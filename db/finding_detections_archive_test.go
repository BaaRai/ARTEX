package db

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Task archives and reports carry detections (issue #93): finding_detections and detection_rules go into the
// package of a task that has them, come back with the finding, run, rule and parent mapping unchanged, and a task
// without them produces the package it always produced.

const archiveRuleCanary = "CANARY-RULE-BODY-5512"

// detArchive is a task archived with detections, and the facts to compare after the restore.
type detArchive struct {
	x        *detLayer
	taskID   int64
	findings map[string]int64 // by name: "a" (two runs, variant, gap), "b" (tombstone), "c" (failed run), "d" (none)
	archive  *TaskArchive
	snapshot *TaskArchiveSnapshot
	runs     string // the run rows before the archive, as JSON, without the conversation
	rules    string
	exports  string
}

func (x *detLayer) taskFinding(taskID int64, label string) int64 {
	x.t.Helper()
	return mustFinding(x.t, x.d, taskID, label)
}

// dumpDetections returns the rows of both tables of the given findings as JSON, runs without conversation_id (it
// is NULL after a restore on purpose), in id order.
func (x *detLayer) dumpDetections(findings ...int64) (runs, rules string) {
	x.t.Helper()
	runs = x.text(`SELECT COALESCE(jsonb_agg(to_jsonb(d) - 'conversation_id' ORDER BY d.id)::text, '[]') FROM finding_detections d WHERE d.finding_id = ANY($1::bigint[])`, findings)
	rules = x.text(`SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id)::text, '[]') FROM detection_rules r WHERE r.finding_id = ANY($1::bigint[])`, findings)
	return runs, rules
}

func (x *detLayer) exportJSON(findings ...int64) string {
	x.t.Helper()
	m, err := x.d.DetectionExportsForFindings(x.ctx, findings)
	if err != nil {
		x.t.Fatal(err)
	}
	blob, err := json.Marshal(m)
	if err != nil {
		x.t.Fatal(err)
	}
	return string(blob)
}

// buildDetArchive makes the task and its detections and takes the archive to the point where the purge is done.
func buildDetArchive(t *testing.T, label string) *detArchive {
	t.Helper()
	x := newDetLayer(t, label)
	if err := x.d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := x.d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := x.d.CreateTask("archive detections "+label, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fx := &detArchive{x: x, taskID: task.ID, findings: map[string]int64{}}
	for _, n := range []string{"a", "b", "c", "d"} {
		fx.findings[n] = x.taskFinding(task.ID, label+"-"+n)
	}

	// The first run of finding a is an agent run: it keeps its conversation until it ends, and the archive does not carry the conversation.
	agentRun := x.create(fx.findings["a"], "agent")
	x.exec(`UPDATE finding_detections SET status='completed', outcome='unvalidated', finished_at=now() WHERE id=$1`, agentRun.ID)
	if x.count(`SELECT count(*) FROM finding_detections WHERE id=$1 AND conversation_id IS NOT NULL`, agentRun.ID) != 1 {
		t.Fatal("the agent run has no conversation")
	}

	// Finding a: an older run, and a latest run with a validated Sigma rule, a native variant of it, and a rule
	// with a telemetry gap.
	old := x.runningRun(fx.findings["a"])
	if err := x.d.FinishFindingDetection(x.ctx, old, DetectionFinish{Status: "completed", Outcome: "unvalidated",
		Rules: []DetectionRuleInput{sigmaRule("older")}}); err != nil {
		t.Fatal(err)
	}
	run := x.runningRun(fx.findings["a"])
	x.withAssets(run, impervaAssets)
	hits, none := 3, 0
	validated := impervaSigma(archiveRuleCanary + " validated")
	validated.Validation, validated.PositiveHits, validated.BaselineHits = "validated", &hits, &none
	validated.Body = "title: " + archiveRuleCanary + "\n"
	variant := DetectionRuleInput{ParentRef: 1, Stage: "attempt", Format: "waf_imperva", Title: "variant", Body: "block /login"}
	gap := impervaSigma("gap")
	gap.Stage, gap.Validation = "success", "telemetry_gap"
	gap.ValidationDetail = json.RawMessage(`{"sample_rows":["SECRET-SAMPLE-ROW"]}`)
	if err := x.d.FinishFindingDetection(x.ctx, run, DetectionFinish{Status: "completed", Outcome: "partial", Summary: "s",
		Rules: []DetectionRuleInput{validated, variant, gap}}); err != nil {
		t.Fatal(err)
	}
	// Finding b: an automatic run deleted into a tombstone. Finding c: a failed run. Finding d: nothing.
	auto, _, _, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: fx.findings["b"], Path: "engine", TriggerKind: "auto", AutoAttempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	x.exec(`UPDATE finding_detections SET status='failed', finished_at=now() WHERE id=$1`, auto.ID)
	if tomb, err := x.d.DeleteFindingDetection(x.ctx, auto.ID); err != nil || !tomb {
		t.Fatalf("tombstone: %t %v", tomb, err)
	}
	failed := x.runningRun(fx.findings["c"])
	if err := x.d.FinishFindingDetection(x.ctx, failed, DetectionFinish{Status: "failed", EndCode: "model_failed", Error: "model failed"}); err != nil {
		t.Fatal(err)
	}

	all := []int64{fx.findings["a"], fx.findings["b"], fx.findings["c"], fx.findings["d"]}
	fx.runs, fx.rules = x.dumpDetections(all...)
	fx.exports = x.exportJSON(all...)
	if x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[])`, all) != 5 || x.count(`SELECT count(*) FROM detection_rules WHERE finding_id=$1`, fx.findings["a"]) != 4 {
		t.Fatal("the fixture has the wrong number of rows")
	}

	if err := x.d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if fx.archive, err = x.d.QueueTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = x.d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snap, err := x.d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = x.d.CompleteTaskArchive(fx.archive.ID, snap, "/tmp/finding-detections-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	fx.snapshot = &TaskArchiveSnapshot{}
	if err = json.Unmarshal(blob, fx.snapshot); err != nil {
		t.Fatal(err)
	}
	return fx
}

func (fx *detArchive) startRestore() {
	fx.x.t.Helper()
	if _, err := fx.x.d.QueueTaskArchiveRestore(fx.archive.ID); err != nil {
		fx.x.t.Fatal(err)
	}
	if _, err := fx.x.d.ClaimTaskArchiveJob(fx.x.t.Context()); err != nil {
		fx.x.t.Fatal(err)
	}
}

func (fx *detArchive) ids() []int64 {
	return []int64{fx.findings["a"], fx.findings["b"], fx.findings["c"], fx.findings["d"]}
}

// editTable rewrites one table of a cloned snapshot.
func editTable(t *testing.T, s *TaskArchiveSnapshot, table string, edit func(rows []map[string]any) []map[string]any) *TaskArchiveSnapshot {
	t.Helper()
	c := cloneSnapshot(s)
	var rows []map[string]any
	if err := json.Unmarshal(c.Tables[table], &rows); err != nil {
		t.Fatalf("snapshot has no usable %s table: %v", table, err)
	}
	blob, err := json.Marshal(edit(rows))
	if err != nil {
		t.Fatal(err)
	}
	c.Tables[table] = blob
	return c
}

// Acceptance of issue #93: export, archive, restore keeps the finding, run, rule and parent mapping identical.
func TestTaskArchiveRoundTripKeepsDetections(t *testing.T) {
	fx := buildDetArchive(t, "detrt")
	x := fx.x
	if fx.snapshot.FormatVersion != TaskArchiveFormatDetections {
		t.Errorf("format = %d, want %d for a package that carries detections", fx.snapshot.FormatVersion, TaskArchiveFormatDetections)
	}
	if got := fx.snapshot.DataCounts["finding_detections"]; got != 5 {
		t.Errorf("data_counts.finding_detections = %d, want 5 (counts=%v)", got, fx.snapshot.DataCounts)
	}
	if got := fx.snapshot.DataCounts["detection_rules"]; got != 4 {
		t.Errorf("data_counts.detection_rules = %d, want 4", got)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[])`, fx.ids()); n != 0 {
		t.Fatalf("%d runs remain in the hot store after the purge", n)
	}
	if rec := x.count(`SELECT count(*) FROM task_archives WHERE id=$1 AND format_version=$2`, fx.archive.ID, TaskArchiveFormatDetections); rec != 1 {
		t.Error("the archive record does not carry the format of the package")
	}

	fx.startRestore()
	if _, err := x.d.RestoreTaskArchive(fx.archive.ID, fx.snapshot, 0); err != nil {
		t.Fatal(err)
	}
	runs, rules := x.dumpDetections(fx.ids()...)
	if runs != fx.runs {
		var got, want []map[string]any
		_ = json.Unmarshal([]byte(runs), &got)
		_ = json.Unmarshal([]byte(fx.runs), &want)
		for i := range want {
			if i >= len(got) {
				t.Errorf("run %v is missing after the restore", want[i]["id"])
				continue
			}
			for k, v := range want[i] {
				if !reflect.DeepEqual(got[i][k], v) {
					t.Errorf("run %v column %s: got %v, want %v", want[i]["id"], k, got[i][k], v)
				}
			}
		}
		t.Errorf("restored runs differ (%d rows, want %d)", len(got), len(want))
	}
	if rules != fx.rules {
		t.Errorf("restored rules differ:\n got  %s\nwant %s", rules, fx.rules)
	}
	if got := x.exportJSON(fx.ids()...); got != fx.exports {
		t.Errorf("the export of the restored findings differs:\n got  %s\nwant %s", got, fx.exports)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[]) AND conversation_id IS NOT NULL`, fx.ids()); n != 0 {
		t.Errorf("%d restored runs still point to a conversation", n)
	}
	// The variant's parent link points at the restored Sigma rule of the same run and finding.
	if n := x.count(`SELECT count(*) FROM detection_rules v JOIN detection_rules p ON p.id=v.parent_id AND p.detection_id=v.detection_id
		WHERE v.format='waf_imperva' AND v.validation='unvalidated' AND p.format='sigma' AND p.finding_id=v.finding_id AND v.finding_id=$1`, fx.findings["a"]); n != 1 {
		t.Errorf("the variant is not linked to its Sigma rule: %d", n)
	}
	// The tombstone came back: the automatic attempt stays used.
	if _, _, _, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: fx.findings["b"], Path: "engine", TriggerKind: "auto", AutoAttempt: 1}); !errors.Is(err, ErrDetectionAutoRunExists) {
		t.Errorf("the attempt of the tombstone was reusable after the restore: %v", err)
	}
	// A new run still gets a fresh id.
	if _, _, created, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: fx.findings["d"], Path: "engine"}); err != nil || !created {
		t.Errorf("a run after the restore: created=%t err=%v", created, err)
	}
	// The restore does not leave a second copy: the archived rows are not carried a second time.
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[])`, fx.ids()); n != 6 {
		t.Errorf("runs after restore and one new run = %d, want 6", n)
	}
}

// Steps and query results are the run log, not results: they are not in the package.
func TestTaskArchivePackageHasOnlyRunsAndRules(t *testing.T) {
	fx := buildDetArchive(t, "detpkg")
	for name := range fx.snapshot.Tables {
		if name == "detection_steps" || name == "detection_query_results" {
			t.Errorf("the package carries %s", name)
		}
	}
	for _, want := range []string{"finding_detections", "detection_rules"} {
		if _, ok := fx.snapshot.Tables[want]; !ok {
			t.Errorf("the package lacks %s", want)
		}
	}
}

// With no detection rows the package is what it was: no detection key, no count, the previous format.
func TestTaskArchiveWithoutDetectionsIsUnchanged(t *testing.T) {
	x := newDetLayer(t, "detnone")
	taskID, _ := x.archiveTask()
	snap, err := x.d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.FormatVersion != TaskArchiveBaseFormatVersion {
		t.Errorf("format = %d, want %d", snap.FormatVersion, TaskArchiveBaseFormatVersion)
	}
	for _, name := range []string{"finding_detections", "detection_rules"} {
		if _, ok := snap.Tables[name]; ok {
			t.Errorf("the package of a task without detections has the table %s", name)
		}
		if _, ok := snap.DataCounts[name]; ok {
			t.Errorf("the package of a task without detections counts %s", name)
		}
	}
	// The same after a run was started and deleted for good (a manual run leaves no row).
	f := x.taskFinding(taskID, "later")
	run := x.runningRun(f)
	if err := x.d.FinishFindingDetection(x.ctx, run, DetectionFinish{Status: "completed", Outcome: "unvalidated"}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.d.DeleteFindingDetection(x.ctx, run); err != nil {
		t.Fatal(err)
	}
	snap, err = x.d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Tables["finding_detections"]; ok || snap.FormatVersion != TaskArchiveBaseFormatVersion {
		t.Errorf("after the run was deleted: format %d, has table %t", snap.FormatVersion, ok)
	}
}

// An older release writes no detections; rows in a package of format 3 are not a package this release wrote.
func TestTaskArchiveRestoreRejectsDetectionsInAnOlderFormat(t *testing.T) {
	fx := buildDetArchive(t, "detold")
	old := cloneSnapshot(fx.snapshot)
	old.FormatVersion = TaskArchiveBaseFormatVersion
	fx.startRestore()
	if _, err := fx.x.d.RestoreTaskArchive(fx.archive.ID, old, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
		t.Fatalf("restore of detections in format 3: err = %v, want ErrTaskArchiveFormatMismatch", err)
	}
	if n := fx.x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[])`, fx.ids()); n != 0 {
		t.Errorf("a refused restore left %d runs", n)
	}
	if n := countTaskFindings(t, fx.x.d, fx.taskID); n != 0 {
		t.Errorf("a refused restore left %d findings", n)
	}
}

// A run that was still active in the package comes back stopped.
func TestTaskArchiveRestoreStopsAnActiveRun(t *testing.T) {
	fx := buildDetArchive(t, "detact")
	a := fx.findings["a"]
	edited := editTable(t, fx.snapshot, "finding_detections", func(rows []map[string]any) []map[string]any {
		last := rows[0]
		for _, r := range rows {
			if f, _ := r["finding_id"].(float64); int64(f) == a {
				last = r
			}
		}
		last["status"], last["finished_at"], last["claimed_at"] = "running", nil, "2026-01-01T00:00:00Z"
		return rows
	})
	fx.startRestore()
	if _, err := fx.x.d.RestoreTaskArchive(fx.archive.ID, edited, 0); err != nil {
		t.Fatal(err)
	}
	if n := fx.x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[]) AND status IN ('pending','running')`, fx.ids()); n != 0 {
		t.Errorf("%d restored runs are active", n)
	}
	if n := fx.x.count(`SELECT count(*) FROM finding_detections WHERE finding_id=$1 AND status='stopped' AND end_code=$2 AND finished_at IS NOT NULL AND claimed_at IS NULL`, a, archiveEndCodeActive); n != 1 {
		t.Errorf("stopped runs with the end code = %d, want 1", n)
	}
}

// Restore refuses rows that a write would have refused, names the row and never quotes rule text, and rolls the
// whole restore back.
func TestTaskArchiveRestoreRefusesBadDetectionRows(t *testing.T) {
	fx := buildDetArchive(t, "detbad")
	variantOf := func(rows []map[string]any) map[string]any {
		for _, r := range rows {
			if r["format"] == "waf_imperva" {
				return r
			}
		}
		t.Fatal("no variant in the package")
		return nil
	}
	rulesCases := map[string]func(rows []map[string]any) []map[string]any{
		"variant that claims to be validated": func(rows []map[string]any) []map[string]any {
			v := variantOf(rows)
			v["validation"] = "validated"
			v["body"] = archiveRuleCanary
			return rows
		},
		"variant with hit counts": func(rows []map[string]any) []map[string]any {
			variantOf(rows)["positive_hits"] = 2
			return rows
		},
		"variant without a parent": func(rows []map[string]any) []map[string]any {
			variantOf(rows)["parent_id"] = nil
			return rows
		},
		"variant whose body fails the shared check": func(rows []map[string]any) []map[string]any {
			variantOf(rows)["body"] = strings.Repeat(archiveRuleCanary, 400)
			return rows
		},
		"duplicate rule id": func(rows []map[string]any) []map[string]any {
			return append(rows, rows[0])
		},
		"rule of a run that is not in the package": func(rows []map[string]any) []map[string]any {
			rows[0]["detection_id"] = 99999999
			return rows
		},
		"rule that names another finding than its run": func(rows []map[string]any) []map[string]any {
			rows[0]["finding_id"] = fx.findings["c"]
			return rows
		},
	}
	for name, edit := range rulesCases {
		t.Run(name, func(t *testing.T) {
			edited := editTable(t, fx.snapshot, "detection_rules", edit)
			fx.restoreMustFail(t, edited)
		})
	}
	t.Run("run of a finding of another task", func(t *testing.T) {
		other, err := fx.x.d.CreateTask("other", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		foreign := fx.x.taskFinding(other.ID, "foreign")
		edited := editTable(t, fx.snapshot, "finding_detections", func(rows []map[string]any) []map[string]any {
			rows[0]["finding_id"] = foreign
			return rows
		})
		fx.restoreMustFail(t, edited)
	})
	t.Run("more runs than a finding may hold", func(t *testing.T) {
		edited := editTable(t, fx.snapshot, "finding_detections", func(rows []map[string]any) []map[string]any {
			base := rows[0]
			for i := 0; i <= MaxDetectionRunsPerFinding; i++ {
				c := map[string]any{}
				for k, v := range base {
					c[k] = v
				}
				c["id"] = 900000 + i
				rows = append(rows, c)
			}
			return rows
		})
		fx.restoreMustFail(t, edited)
	})
	t.Run("rules without runs", func(t *testing.T) {
		edited := cloneSnapshot(fx.snapshot)
		edited.Tables["finding_detections"] = json.RawMessage("[]")
		fx.restoreMustFail(t, edited)
	})
}

// restoreMustFail restores the snapshot, expects an error without rule text, and expects nothing to be left.
func (fx *detArchive) restoreMustFail(t *testing.T, s *TaskArchiveSnapshot) {
	t.Helper()
	fx.startRestoreAgain(t)
	_, err := fx.x.d.RestoreTaskArchive(fx.archive.ID, s, 0)
	if err == nil {
		t.Fatal("the restore accepted the row")
	}
	if strings.Contains(err.Error(), archiveRuleCanary) || strings.Contains(err.Error(), "SECRET-SAMPLE-ROW") {
		t.Errorf("the error quotes rule text: %v", err)
	}
	if n := fx.x.count(`SELECT count(*) FROM finding_detections WHERE finding_id = ANY($1::bigint[])`, fx.ids()); n != 0 {
		t.Errorf("a failed restore left %d runs", n)
	}
	if n := countTaskFindings(t, fx.x.d, fx.taskID); n != 0 {
		t.Errorf("a failed restore left %d findings", n)
	}
	if n := fx.x.count(`SELECT count(*) FROM task_archives WHERE id=$1 AND state='restoring'`, fx.archive.ID); n != 1 {
		t.Error("a failed restore changed the archive state")
	}
}

// startRestoreAgain puts the archive back to the state a restore job runs in, after a failed attempt.
func (fx *detArchive) startRestoreAgain(t *testing.T) {
	t.Helper()
	fx.x.exec(`UPDATE task_archives SET state='restoring' WHERE id=$1`, fx.archive.ID)
}

// Purge: rows that changed since the snapshot fail the archive and delete nothing.
func TestTaskArchivePurgeRefusesDetectionRowsThatChangedSinceTheSnapshot(t *testing.T) {
	for name, change := range map[string]func(x *detLayer, run, finding int64){
		"a run was deleted": func(x *detLayer, run, finding int64) {
			if _, err := x.d.DeleteFindingDetection(x.ctx, run); err != nil {
				t.Fatal(err)
			}
		},
		"a rule was added": func(x *detLayer, run, finding int64) {
			x.exec(`INSERT INTO detection_rules(detection_id, finding_id, stage, format, body, title) VALUES ($1,$2,'attempt','sigma','x','late')`, run, finding)
		},
		"a new run appeared": func(x *detLayer, run, finding int64) {
			x.exec(`INSERT INTO finding_detections(finding_id, path, snapshot, status) VALUES ($1,'engine','{}','failed')`, finding)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newDetLayer(t, "detchg"+string(rune('a'+len(name)%20)))
			taskID, f := x.archiveTask()
			run := x.runningRun(f)
			if err := x.d.FinishFindingDetection(x.ctx, run, DetectionFinish{Status: "completed", Outcome: "unvalidated", Rules: []DetectionRuleInput{sigmaRule("kept")}}); err != nil {
				t.Fatal(err)
			}
			job, snap := x.archiveUntilPurge(taskID)
			if _, ok := snap.Tables["finding_detections"]; !ok {
				t.Fatal("the snapshot has no runs")
			}
			change(x, run, f)
			err := x.d.CompleteTaskArchive(job.ID, snap, "/nonexistent/detection-archive.tar.zst", "0", 1, 1)
			if !errors.Is(err, ErrTaskArchiveDetectionsChanged) {
				t.Fatalf("purge: err = %v, want ErrTaskArchiveDetectionsChanged", err)
			}
			if n := x.count(`SELECT count(*) FROM findings WHERE id=$1`, f); n != 1 {
				t.Error("a refused purge deleted the finding")
			}
			if n := x.count(`SELECT count(*) FROM tasks WHERE id=$1 AND deleted_at IS NULL AND archived_at IS NULL`, taskID); n != 1 {
				t.Error("a refused purge changed the task")
			}
		})
	}
}

// The export of a finding carries the rule and the counts, never validation detail; variants nest and are unvalidated.
func TestDetectionExportCarriesNoValidationDetail(t *testing.T) {
	fx := buildDetArchive(t, "detexp")
	fx.startRestore()
	if _, err := fx.x.d.RestoreTaskArchive(fx.archive.ID, fx.snapshot, 0); err != nil {
		t.Fatal(err)
	}
	m, err := fx.x.d.DetectionExportsForFindings(fx.x.ctx, fx.ids())
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(m)
	if strings.Contains(string(blob), "SECRET-SAMPLE-ROW") || strings.Contains(string(blob), "validation_detail") {
		t.Errorf("the export carries validation detail: %s", blob)
	}
	e := m[fx.findings["a"]]
	if e == nil {
		t.Fatal("no export for finding a")
	}
	if e.Path != "engine" || len(e.Rules) != 2 {
		t.Fatalf("latest run = %s with %d root rules", e.Path, len(e.Rules))
	}
	if m[fx.findings["d"]] != nil {
		t.Error("a finding without a run has an export")
	}
	if m[fx.findings["b"]] != nil {
		t.Error("a finding with only a tombstone has an export")
	}
	if e := m[fx.findings["c"]]; e == nil || e.StatusLabel() != "failed" {
		t.Errorf("failed run export = %+v", e)
	}
}

// The latest run is the run of the summary, with its own rules and counts, and the variants nest under their rule.
func TestDetectionExportUsesTheLatestRunAndNestsVariants(t *testing.T) {
	x := newDetLayer(t, "detexp2")
	f := x.finding()
	old := x.runningRun(f)
	if err := x.d.FinishFindingDetection(x.ctx, old, DetectionFinish{Status: "completed", Outcome: "unvalidated", Rules: []DetectionRuleInput{sigmaRule("older")}}); err != nil {
		t.Fatal(err)
	}
	run := x.runningRun(f)
	x.withAssets(run, impervaAssets)
	hits, none := 2, 0
	s1 := impervaSigma("one")
	s1.Validation, s1.PositiveHits, s1.BaselineHits, s1.AttackTechniques = "validated", &hits, &none, []string{"T1190", "T1059"}
	s2 := impervaSigma("two")
	s2.Validation, s2.AttackTechniques = "telemetry_gap", []string{"T1190"}
	v := DetectionRuleInput{ParentRef: 1, Stage: "attempt", Format: "waf_imperva", Title: "v", Body: "block /login"}
	if err := x.d.FinishFindingDetection(x.ctx, run, DetectionFinish{Status: "completed", Outcome: "partial", Rules: []DetectionRuleInput{s1, v, s2}}); err != nil {
		t.Fatal(err)
	}
	m, err := x.d.DetectionExportsForFindings(x.ctx, []int64{f})
	if err != nil {
		t.Fatal(err)
	}
	e := m[f]
	if e == nil || e.RunID != run || len(e.Rules) != 2 {
		t.Fatalf("export = %+v", e)
	}
	if len(e.Rules[0].Variants) != 1 || !e.Rules[0].Variants[0].NativeVariant() || e.Rules[0].Variants[0].Validation != "unvalidated" || e.Rules[0].Variants[0].PositiveHits != nil {
		t.Errorf("variant = %+v", e.Rules[0].Variants)
	}
	c := e.Counts()
	if c.RulesTotal != 2 || c.Validated != 1 || c.TelemetryGap != 1 || !reflect.DeepEqual(c.Techniques, []string{"T1059", "T1190"}) {
		t.Errorf("counts = %+v", c)
	}
	// The counts are those of the summary the lists show.
	sums, err := x.d.DetectionSummariesForFindings(x.ctx, []int64{f})
	if err != nil {
		t.Fatal(err)
	}
	if s := sums[f]; s.RulesTotal != c.RulesTotal || s.Validated != c.Validated || s.TelemetryGap != c.TelemetryGap {
		t.Errorf("summary %+v disagrees with the export counts %+v", s, c)
	}
	if e.StatusLabel() != "partial" {
		t.Errorf("status label = %q", e.StatusLabel())
	}
}
