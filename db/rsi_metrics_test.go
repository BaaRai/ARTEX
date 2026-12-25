package db

import (
	"fmt"
	"testing"
	"time"
)

// metricsIndex flattens an RSIMetrics snapshot into lookup maps so a test can
// assert exact before/after deltas without depending on rows other tests left
// in a shared database.
type metricsIndex struct {
	lessons  map[string]int // "kind|status" -> count
	usage    map[string]int // mode -> distinct task count
	verdicts map[string]int // verdict -> count
	evLive   int
	evGone   int
}

func indexMetrics(t *testing.T, d *DB) metricsIndex {
	t.Helper()
	m, err := d.RSIMetricsSnapshot(t.Context())
	if err != nil {
		t.Fatalf("RSIMetricsSnapshot: %v", err)
	}
	ix := metricsIndex{
		lessons:  map[string]int{},
		usage:    map[string]int{},
		verdicts: map[string]int{},
		evLive:   m.EvidenceLive,
		evGone:   m.EvidenceWithdrawn,
	}
	for _, l := range m.Lessons {
		ix.lessons[l.Kind+"|"+l.Status] += l.Count
	}
	for _, u := range m.UsageByMode {
		ix.usage[u.Mode] += u.Tasks
	}
	for _, v := range m.RetestVerdicts {
		ix.verdicts[v.Verdict] += v.Count
	}
	return ix
}

func corpusMultiset(t *testing.T, d *DB) map[string]int {
	t.Helper()
	rows, err := d.RSILiftCorpus(t.Context())
	if err != nil {
		t.Fatalf("RSILiftCorpus: %v", err)
	}
	ms := map[string]int{}
	for _, r := range rows {
		ms[r.Arm+"|"+r.Status]++
	}
	return ms
}

// TestRSIMetricsSnapshotDeltas inserts a known set of lessons, evidence, usage,
// retest, and findings, and asserts the EXACT change each metric reports. Using
// deltas (after minus before) keeps the assertions exact on a shared dev DB.
func TestRSIMetricsSnapshotDeltas(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	before := indexMetrics(t, d)
	corpusBefore := corpusMultiset(t, d)

	// Two tasks: one will be the inject arm, one the holdout arm.
	taskInj, err := d.CreateTaskWithOptions("rsi metrics inject", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-metrics-inj-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "inj task", d.DeleteTask(taskInj.ID)) })
	taskHld, err := d.CreateTaskWithOptions("rsi metrics holdout", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-metrics-hld-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "hld task", d.DeleteTask(taskHld.ID)) })

	// Inject-arm findings: 3 confirmed + 1 false_positive. Holdout-arm: 1 + 3.
	injFindings := []string{"confirmed", "confirmed", "confirmed", "false_positive"}
	hldFindings := []string{"confirmed", "false_positive", "false_positive", "false_positive"}
	var firstInjFinding int64
	insertFinding := func(taskID int64, status string, i int) int64 {
		var id int64
		if err := d.QueryRow(`
			INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
			VALUES ($1,'xss',$2,'s','high',$3) RETURNING id`,
			taskID, fmt.Sprintf("F%d-%d", stamp, i), status).Scan(&id); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, id) })
		return id
	}
	for i, s := range injFindings {
		id := insertFinding(taskInj.ID, s, i)
		if i == 0 {
			firstInjFinding = id
		}
	}
	for i, s := range hldFindings {
		insertFinding(taskHld.ID, s, 100+i)
	}

	// Two lessons (positive + negative), both status candidate; evidence: 2 live
	// + 1 withdrawn on the positive lesson.
	var posLesson, negLesson int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive','cue-pos','act-pos') RETURNING id`,
		fmt.Sprintf("pos-%d", stamp)).Scan(&posLesson); err != nil {
		t.Fatalf("insert positive lesson: %v", err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, posLesson) })
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'negative','cue-neg','act-neg') RETURNING id`,
		fmt.Sprintf("neg-%d", stamp)).Scan(&negLesson); err != nil {
		t.Fatalf("insert negative lesson: %v", err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, negLesson) })
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
		VALUES ($1,'finding',1,'a'),($1,'finding',2,'b')`, posLesson); err != nil {
		t.Fatalf("insert live evidence: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,withdrawn_at)
		VALUES ($1,'finding',3,'c',now())`, posLesson); err != nil {
		t.Fatalf("insert withdrawn evidence: %v", err)
	}

	// Usage: the inject task saw the lesson in inject mode; the holdout task in
	// shadow mode. The lift corpus derives each task's arm from this.
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode)
		VALUES ($1,$2,'inject')`, posLesson, taskInj.ID); err != nil {
		t.Fatalf("insert inject usage: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode)
		VALUES ($1,$2,'shadow')`, posLesson, taskHld.ID); err != nil {
		t.Fatalf("insert shadow usage: %v", err)
	}

	// One completed retest with a reproduced verdict (conversation_id is
	// nullable; snapshot is NOT NULL so pass an empty object).
	if _, err := d.Exec(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot)
		VALUES ($1,'completed','reproduced','{}')`, firstInjFinding); err != nil {
		t.Fatalf("insert retest: %v", err)
	}

	after := indexMetrics(t, d)

	// Exact metric deltas.
	if got := after.lessons["positive|candidate"] - before.lessons["positive|candidate"]; got != 1 {
		t.Fatalf("positive|candidate delta = %d, want 1", got)
	}
	if got := after.lessons["negative|candidate"] - before.lessons["negative|candidate"]; got != 1 {
		t.Fatalf("negative|candidate delta = %d, want 1", got)
	}
	if got := after.evLive - before.evLive; got != 2 {
		t.Fatalf("evidence_live delta = %d, want 2", got)
	}
	if got := after.evGone - before.evGone; got != 1 {
		t.Fatalf("evidence_withdrawn delta = %d, want 1", got)
	}
	if got := after.usage["inject"] - before.usage["inject"]; got != 1 {
		t.Fatalf("usage inject distinct-tasks delta = %d, want 1", got)
	}
	if got := after.usage["shadow"] - before.usage["shadow"]; got != 1 {
		t.Fatalf("usage shadow distinct-tasks delta = %d, want 1", got)
	}
	if got := after.verdicts["reproduced"] - before.verdicts["reproduced"]; got != 1 {
		t.Fatalf("retest reproduced delta = %d, want 1", got)
	}

	// Exact corpus delta: inject arm gained 3 confirmed + 1 fp; holdout 1 + 3.
	corpusAfter := corpusMultiset(t, d)
	wantDelta := map[string]int{
		"inject|confirmed":        3,
		"inject|false_positive":   1,
		"holdout|confirmed":       1,
		"holdout|false_positive":  3,
	}
	for k, want := range wantDelta {
		if got := corpusAfter[k] - corpusBefore[k]; got != want {
			t.Fatalf("corpus delta[%s] = %d, want %d", k, got, want)
		}
	}
}

// TestRSILiftCorpusArmPrecedence proves the bool_or rule: a task that saw
// lessons in BOTH shadow and inject mode is in the inject arm (any injection
// puts it in treatment). This is the positive twin of the holdout tagging in
// the deltas test: adding an inject row to a shadow-only task moves its findings
// from the holdout arm to the inject arm.
func TestRSILiftCorpusArmPrecedence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	task, err := d.CreateTaskWithOptions("rsi arm precedence", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-arm-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "arm task", d.DeleteTask(task.ID)) })

	var fid int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,'ssrf',$2,'s','high','confirmed') RETURNING id`,
		task.ID, fmt.Sprintf("AF%d", stamp)).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	var lesson int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive','cue','act') RETURNING id`,
		fmt.Sprintf("arm-%d", stamp)).Scan(&lesson); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, lesson) })

	// Shadow only: the finding is in the holdout arm.
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode)
		VALUES ($1,$2,'shadow')`, lesson, task.ID); err != nil {
		t.Fatal(err)
	}
	shadowOnly := corpusMultiset(t, d)

	// Add an inject row for the same task: bool_or flips it to the inject arm.
	if _, err := d.Exec(`INSERT INTO rsi_lesson_usage(lesson_id,task_id,mode)
		VALUES ($1,$2,'inject')`, lesson, task.ID); err != nil {
		t.Fatal(err)
	}
	withInject := corpusMultiset(t, d)

	// Shadow-only: this task's confirmed finding counted as holdout, not inject.
	if got := shadowOnly["holdout|confirmed"] - withInject["holdout|confirmed"]; got != 1 {
		t.Fatalf("holdout|confirmed should drop by 1 when inject is added, dropped %d", got)
	}
	if got := withInject["inject|confirmed"] - shadowOnly["inject|confirmed"]; got != 1 {
		t.Fatalf("inject|confirmed should rise by 1 when inject is added, rose %d", got)
	}
}
