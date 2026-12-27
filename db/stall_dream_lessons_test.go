package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// dreamStallEvidence returns the live evidence rows this exploration/source
// produced, plus the single lesson's kind and status, so a test can assert the
// exact source/kind/status fields the closed loop is expected to write.
func dreamStallEvidence(t *testing.T, d *DB, sourceKind string, sourceID int64) (evidenceRows int, lessonCount int, kind, status string) {
	t.Helper()
	if err := d.QueryRow(`SELECT count(*) FROM rsi_lesson_evidence
		WHERE source_kind=$1 AND source_id=$2 AND withdrawn_at IS NULL`, sourceKind, sourceID).Scan(&evidenceRows); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(DISTINCT l.id)
		FROM rsi_lessons l JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
		WHERE e.source_kind=$1 AND e.source_id=$2 AND e.withdrawn_at IS NULL`, sourceKind, sourceID).Scan(&lessonCount); err != nil {
		t.Fatal(err)
	}
	// kind/status left empty when there is no lesson; the caller asserts counts.
	_ = d.QueryRow(`SELECT l.kind, l.status
		FROM rsi_lessons l JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
		WHERE e.source_kind=$1 AND e.source_id=$2 AND e.withdrawn_at IS NULL
		ORDER BY l.id DESC LIMIT 1`, sourceKind, sourceID).Scan(&kind, &status)
	return
}

// TestPlannerStallEmitsLessonCandidate is the stall half of the closed loop: a
// recorded 'stalled' planning round must produce exactly one unvalidated lesson
// candidate (source_kind=stall, kind=caution, status=candidate), while a normal
// (non-stall) 'active' round on a second exploration produces none. Both run
// with lessons enabled, so the only difference is the recorded state.
func TestPlannerStallEmitsLessonCandidate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	t.Setenv("ARTEX_RSI_LESSONS_ENABLED", "1")
	ctx := context.Background()
	stamp := time.Now().UnixNano()

	stallTask, err := d.CreateTask(fmt.Sprintf("stall-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(stallTask.ID) })
	stallExp := stallTask.ExplorationID
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id IN
			(SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='stall' AND source_id=$1)`, stallExp)
	})

	activeTask, err := d.CreateTask(fmt.Sprintf("active-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(activeTask.ID) })
	activeExp := activeTask.ExplorationID

	snap := PlanningSnapshot{Fingerprint: fmt.Sprintf("fp-%d", stamp)}

	// Negative/suppressed case: a normal active round emits no candidate.
	if err := d.Exploration(activeExp).SavePlanningProgress(ctx, snap, "active", "progressing", nil); err != nil {
		t.Fatal(err)
	}
	if rows, lessons, _, _ := dreamStallEvidence(t, d, "stall", activeExp); rows != 0 || lessons != 0 {
		t.Fatalf("active (non-stall) round emitted a candidate: evidence=%d lessons=%d, want 0/0", rows, lessons)
	}

	// Positive case: a stalled round emits exactly one candidate.
	if err := d.Exploration(stallExp).SavePlanningProgress(ctx, snap, "stalled", "no new graph input", nil); err != nil {
		t.Fatal(err)
	}
	rows, lessons, kind, status := dreamStallEvidence(t, d, "stall", stallExp)
	if rows != 1 {
		t.Fatalf("stall evidence rows=%d, want 1", rows)
	}
	if lessons != 1 {
		t.Fatalf("stall lesson count=%d, want 1", lessons)
	}
	if kind != "caution" {
		t.Fatalf("stall lesson kind=%q, want %q", kind, "caution")
	}
	if status != "candidate" {
		t.Fatalf("stall lesson status=%q, want %q", status, "candidate")
	}

	// Idempotent: a second stall on the same exploration re-supports the one
	// lesson rather than writing a second row.
	if err := d.Exploration(stallExp).SavePlanningProgress(ctx, snap, "stalled", "no new graph input", nil); err != nil {
		t.Fatal(err)
	}
	if rows, lessons, _, _ := dreamStallEvidence(t, d, "stall", stallExp); rows != 1 || lessons != 1 {
		t.Fatalf("repeated stall was not idempotent: evidence=%d lessons=%d, want 1/1", rows, lessons)
	}
}

// TestDreamerProposalEmitsLessonCandidate is the Dreamer half of the loop: a
// published Dreamer proposal must become exactly one unvalidated lesson
// candidate (source_kind=dream, kind=caution, status=candidate), evidenced by
// the proposal's own graph node. The positive twin is a normal Dreamer pass
// that proposes nothing: it must emit no candidate. Both run with lessons
// enabled, so the only difference is whether the pass carried a proposal.
func TestDreamerProposalEmitsLessonCandidate(t *testing.T) {
	d, task := dreamerTestTask(t)
	t.Setenv("ARTEX_RSI_LESSONS_ENABLED", "1")
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	expID := task.ExplorationID

	// Twin (no proposal): a pass with no writebacks must emit no candidate.
	if _, err := d.Exploration(expID).AppendActivity(Activity{Kind: "tool_result", Summary: "nothing to propose"}); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal("claim 1", claim, err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, "", nil, nil); err != nil || !ok {
		t.Fatal("empty publish", ok, err)
	}
	if rows, lessons, _, _ := dreamStallEvidence(t, d, "dream", expID); rows != 0 || lessons != 0 {
		t.Fatalf("a proposal-free Dreamer pass emitted a candidate: evidence=%d lessons=%d, want 0/0", rows, lessons)
	}

	// Positive (one proposal): a pass carrying one proposal emits one candidate.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(expID).AppendActivity(Activity{Kind: "tool_result", Summary: "a new observation"}); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal("claim 2", claim, err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"dreamer recovered observation"}]}`, task.ID))
	writebacks := []DreamerWriteback{
		{Kind: KindFact, Payload: map[string]any{"summary": "dreamer recovered observation"}},
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("b", 64), payload, writebacks); err != nil || !ok {
		t.Fatal("proposal publish", ok, err)
	}

	var nodeID int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'
		ORDER BY id DESC LIMIT 1`, expID).Scan(&nodeID); err != nil {
		t.Fatal("dreamer node", err)
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id IN
			(SELECT lesson_id FROM rsi_lesson_evidence WHERE source_kind='dream' AND source_id=$1)`, nodeID)
	})

	rows, lessons, kind, status := dreamStallEvidence(t, d, "dream", nodeID)
	if rows != 1 {
		t.Fatalf("dream evidence rows=%d, want 1", rows)
	}
	if lessons != 1 {
		t.Fatalf("dream lesson count=%d, want 1", lessons)
	}
	if kind != "caution" {
		t.Fatalf("dream lesson kind=%q, want %q", kind, "caution")
	}
	if status != "candidate" {
		t.Fatalf("dream lesson status=%q, want %q", status, "candidate")
	}
}

// TestSpeculativeCandidatesHeldFromInjectionButHumanVisible encodes the
// deliberate dream-provenance invariant. A lesson grounded on an OBSERVED
// outcome (finding/retest) is auto-injectable; a purely speculative stall/dream
// candidate — whose only live evidence is a stall or dream row — is held out of
// injection yet stays visible to the ungated operator read. This is intentional:
// speculative candidates must not steer the planner/worker until a real outcome
// backs them, and their fixed cue means a finding/retest can never attach
// observed evidence to the same lesson row. A future "promote on corroboration"
// feature would add observed evidence via explicit provenance linkage, not by
// loosening this gate — which this test guards against.
func TestSpeculativeCandidatesHeldFromInjectionButHumanVisible(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	task, err := d.CreateTask(fmt.Sprintf("spec-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })

	// Observed, injectable control: a finding-grounded caution lesson.
	observedCue := fmt.Sprintf("observed-%d", stamp)
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'n','s','high','confirmed') RETURNING id`, task.ID, observedCue).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	var observedLesson int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
		VALUES ($1,'caution',$2,'act',NULL,NULL) RETURNING id`,
		fmt.Sprintf("obs-k-%d", stamp), observedCue).Scan(&observedLesson); err != nil {
		t.Fatalf("insert observed lesson: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
		VALUES ($1,'finding',$2,'',0)`, observedLesson, findingID); err != nil {
		t.Fatalf("insert finding evidence: %v", err)
	}

	// Speculative subject: a stall-only caution candidate (source_kind=stall).
	stallCue := fmt.Sprintf("stall-%d", stamp)
	var stallLesson int64
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,category_id,company_id)
		VALUES ($1,'caution',$2,'act',NULL,NULL) RETURNING id`,
		fmt.Sprintf("stall-k-%d", stamp), stallCue).Scan(&stallLesson); err != nil {
		t.Fatalf("insert stall lesson: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail,grounded_evidence_version)
		VALUES ($1,'stall',$2,'state=stalled',0)`, stallLesson, task.ExplorationID); err != nil {
		t.Fatalf("insert stall evidence: %v", err)
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id IN ($1,$2)`, observedLesson, stallLesson)
	})

	hasCue := func(ls []Lesson, cue string) bool {
		for _, l := range ls {
			if l.Cue == cue {
				return true
			}
		}
		return false
	}

	// Injection (gated): observed lesson in, speculative held out.
	inj, err := d.TaskLessonsForInjection(context.Background(), task.ID, 50)
	if err != nil {
		t.Fatalf("TaskLessonsForInjection: %v", err)
	}
	if !hasCue(inj, observedCue) {
		t.Fatalf("observed finding-grounded lesson %q was not injectable; the gate rejects too much", observedCue)
	}
	if hasCue(inj, stallCue) {
		t.Fatalf("speculative stall-only candidate %q was auto-injected; it must be held out", stallCue)
	}

	// Operator read (ungated): both visible to a human.
	all, err := d.TaskLessons(context.Background(), task.ID, 50)
	if err != nil {
		t.Fatalf("TaskLessons: %v", err)
	}
	if !hasCue(all, observedCue) {
		t.Fatalf("observed lesson %q missing from operator read", observedCue)
	}
	if !hasCue(all, stallCue) {
		t.Fatalf("speculative candidate %q missing from operator read; it must stay human-visible", stallCue)
	}
}
