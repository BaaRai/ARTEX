package db

import (
	"fmt"
	"testing"
	"time"
)

// TestTaskLessonsProvenanceGate proves dream-provenance gating: a lesson whose
// only live evidence is a Dreamer proposal (source_kind='dream') is held out of
// selection, while lessons corroborated by an observed outcome — a finding or a
// retest — are selected. Then corroborating the dream lesson with a finding
// brings it in. Everything is scoped to one fresh no-company task so the lessons
// are visible to it; assertions are by cue, so other rows in a shared DB do not
// interfere.
func TestTaskLessonsProvenanceGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	task, err := d.CreateTaskWithOptions("rsi provenance", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-prov-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "prov task", d.DeleteTask(task.ID)) })

	// A real confirmed finding (evidence_version 0) to ground finding-source
	// evidence as fresh + observed.
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,'xss',$2,'s','high','confirmed') RETURNING id`,
		task.ID, fmt.Sprintf("PF%d", stamp)).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, findingID) })

	mkLesson := func(cue string) int64 {
		var id int64
		key := fmt.Sprintf("%s-%d", cue, stamp)
		if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
			VALUES ($1,'positive',$2,'act') RETURNING id`, key, cue).Scan(&id); err != nil {
			t.Fatalf("insert lesson %s: %v", cue, err)
		}
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, id) })
		return id
	}
	addEvidence := func(lessonID int64, kind string, sourceID, grounded int64) {
		if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
			VALUES ($1,$2,$3,'e',$4)`, lessonID, kind, sourceID, grounded); err != nil {
			t.Fatalf("insert %s evidence: %v", kind, err)
		}
	}

	cueDream := fmt.Sprintf("prov-dream-%d", stamp)
	cueFinding := fmt.Sprintf("prov-finding-%d", stamp)
	cueRetest := fmt.Sprintf("prov-retest-%d", stamp)

	dreamLesson := mkLesson(cueDream)
	addEvidence(dreamLesson, "dream", 777001, 0)

	findingLesson := mkLesson(cueFinding)
	addEvidence(findingLesson, "finding", findingID, 0) // fresh (ev 0 == grounded 0) + observed

	retestLesson := mkLesson(cueRetest)
	addEvidence(retestLesson, "retest", 777002, 0) // observed + fresh (non-finding)

	sees := func(cue string) bool { return taskSeesLesson(t, d, task.ID, cue) }

	// Dream-only: held out (no observed corroboration).
	if sees(cueDream) {
		t.Fatalf("dream-only lesson %q was selected; provenance gate did not hold it out", cueDream)
	}
	// Observed (finding) twin: selected.
	if !sees(cueFinding) {
		t.Fatalf("finding-grounded lesson %q was not selected", cueFinding)
	}
	// Observed (retest) twin: a retest corroborates, so it is selected.
	if !sees(cueRetest) {
		t.Fatalf("retest-grounded lesson %q was not selected", cueRetest)
	}

	// Corroborate the dream lesson with an observed finding: now it is selected.
	addEvidence(dreamLesson, "finding", findingID, 0)
	if !sees(cueDream) {
		t.Fatalf("dream lesson %q was not selected after a finding corroborated it", cueDream)
	}
}

// TestInjectionGatesDoNotAffectOperatorReads guards the split between the
// injection-gated path and the operator read path: the staleness/provenance
// gates must apply ONLY to injection, never to TaskLessons, which backs the
// operator-facing read endpoint. Same lesson, same task, so the gate is the
// only variable — read returns it (positive), injection holds it out (negative).
func TestInjectionGatesDoNotAffectOperatorReads(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	task, err := d.CreateTaskWithOptions("rsi read-vs-inject", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-rvi-%d", stamp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "rvi task", d.DeleteTask(task.ID)) })

	cue := fmt.Sprintf("rvi-dream-%d", stamp)
	var lessonID int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive',$2,'act') RETURNING id`, cue, cue).Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, lessonID) })
	// Dream-only evidence: uncorroborated, so injection must hold it out.
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
		VALUES ($1,'dream',888001,'e',0)`, lessonID); err != nil {
		t.Fatal(err)
	}

	has := func(ls []Lesson) bool {
		for _, l := range ls {
			if l.ID == lessonID {
				return true
			}
		}
		return false
	}

	read, err := d.TaskLessons(t.Context(), task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if !has(read) {
		t.Fatalf("operator read (TaskLessons) did not return dream-only lesson %d; injection gates leaked into reads", lessonID)
	}
	inj, err := d.TaskLessonsForInjection(t.Context(), task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if has(inj) {
		t.Fatalf("injection (TaskLessonsForInjection) returned uncorroborated dream-only lesson %d; provenance gate not applied", lessonID)
	}
}
