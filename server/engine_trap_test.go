package server

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestAdmissionRejectsTrapCommittedAfterTerminalSnapshot(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("trap-admission-race", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.pg.RecordTaskTrapAndStop(taskID, strings.Repeat("a", 64), "", "late report", "worker", nil); err != nil {
		t.Fatal(err)
	}
	// A rejected revival must release its transaction before diagnosing the pause.
	m.pg.SetMaxOpenConns(1)
	epochKey := "coverage.epochs." + task.ID
	if err := m.pg.SetSetting(epochKey, "{}"); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "done", "running", false, "resume", false, false, false); err == nil {
		t.Fatal("admission committed running over a pending trap")
	}
	if _, ok, err := m.pg.GetSetting(epochKey); err != nil || !ok {
		t.Fatalf("rejected revival reset coverage epochs: present=%v err=%v", ok, err)
	}
	stored, err := m.pg.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != "done" {
		t.Fatalf("stale admission changed terminal trap state: %+v", stored)
	}
}

func TestClearTaskTrapReleasesSchedulerHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("clear-trap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	stopped, err := m.RecordTaskTrapAndStop(task.ID, strings.Repeat("b", 64), "/workspace/x.pkl", "poisoned", "worker", nil)
	if err != nil || !stopped {
		t.Fatalf("record trap: stopped=%v err=%v", stopped, err)
	}
	if _, err := m.RecordTaskTrapAndStop(task.ID, strings.Repeat("c", 64), "/workspace/y.pkl", "poisoned", "worker", nil); err != nil {
		t.Fatalf("record second trap: %v", err)
	}
	traps, err := m.pg.ListTaskTraps(taskID)
	if err != nil || len(traps) != 2 {
		t.Fatalf("list traps = %+v, %v", traps, err)
	}
	firstTrapID := traps[0].ID
	secondTrapID := traps[1].ID
	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	result, err := s.clearTaskTrap(task, firstTrapID, false)
	if err != nil || !result.TrapCleared || result.PendingTraps != 1 {
		t.Fatalf("clear trap = %+v, %v", result, err)
	}
	if !s.engine.isTaskTrapHeld(task.ID) {
		t.Fatal("scheduler hold was released while another trap remained")
	}
	result, err = s.clearTaskTrap(task, secondTrapID, false)
	if err != nil || !result.TrapCleared || result.PendingTraps != 0 {
		t.Fatalf("clear last trap = %+v, %v", result, err)
	}
	if s.engine.isTaskTrapHeld(task.ID) {
		t.Fatal("scheduler hold survived clearing the last trap")
	}
	if pending, err := m.pg.TaskTrapPending(taskID); err != nil || pending {
		t.Fatalf("pending after clear = %v, %v", pending, err)
	}
}

func TestClearTaskTrapAllowsExplicitFactPauseRecovery(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("fact-pause-recovery", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	hash := strings.Repeat("d", 64)
	if _, inserted, err := task.Store.AddArtifactTrapFact(map[string]any{
		"summary": "explicit malicious artifact", "trap_sha256": hash,
	}, "worker", nil); err != nil || !inserted {
		t.Fatalf("record fact trap: inserted=%v err=%v", inserted, err)
	}
	if _, err := m.RecordTaskTrapAndStop(task.ID, hash, "/workspace/loot.pkl", "poisoned", "worker", nil); err != nil {
		t.Fatalf("record report trap: %v", err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	traps, err := m.pg.ListTaskTraps(taskID)
	if err != nil || len(traps) != 1 {
		t.Fatalf("list report trap = %+v, %v", traps, err)
	}
	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	result, err := s.clearTaskTrap(task, traps[0].ID, true)
	if err != nil || result.Status != "running" || result.PendingTraps != 0 {
		t.Fatalf("explicit recovery = %+v, %v", result, err)
	}
	if hit, err := m.pg.MatchingArtifactTrap(taskID, []string{hash}); err != nil || hit != hash {
		t.Fatalf("fact-backed digest block after recovery = %q, %v", hit, err)
	}
}

func TestClearTaskTrapKeepsSeparateFactPause(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("separate fact pause", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	factHash := strings.Repeat("e", 64)
	reportHash := strings.Repeat("a", 64)
	if _, inserted, err := task.Store.AddArtifactTrapFact(map[string]any{
		"summary": "separate malicious artifact", "trap_sha256": factHash,
	}, "worker", nil); err != nil || !inserted {
		t.Fatalf("record fact trap: inserted=%v err=%v", inserted, err)
	}
	if _, err := m.RecordTaskTrapAndStop(task.ID, reportHash, "/workspace/report.pkl", "poisoned", "worker", nil); err != nil {
		t.Fatalf("record report trap: %v", err)
	}
	traps, err := m.pg.ListTaskTraps(taskID)
	if err != nil || len(traps) != 1 {
		t.Fatalf("list report trap = %+v, %v", traps, err)
	}
	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	result, err := s.clearTaskTrap(task, traps[0].ID, true)
	if err == nil || !strings.Contains(err.Error(), "separate fact-backed") {
		t.Fatalf("separate fact pause clearance = %+v, %v", result, err)
	}
	if !result.TrapCleared || result.PendingTraps != 0 {
		t.Fatalf("report clearance result = %+v", result)
	}
	if hit, err := m.pg.MatchingArtifactTrap(taskID, []string{factHash}); err != nil || hit != factHash {
		t.Fatalf("separate fact digest after report clearance = %q, %v", hit, err)
	}
}

func TestAdmissionRetriesIncompleteTrapCleanup(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("trap cleanup retry", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "timeout"); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Status = "timeout" })
	task.localPauseIncomplete = true
	s := newAdmissionTestServer(m, nil)
	calls := 0
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		calls++
		if calls == 1 {
			return errors.New("cleanup still busy")
		}
		return nil
	}
	if _, err := s.admitTaskAfterTrapClear(task, strings.Repeat("e", 64)); err == nil || !strings.Contains(err.Error(), "cleanup still busy") {
		t.Fatalf("first cleanup retry = %v", err)
	}
	if !task.localPauseIncomplete {
		t.Fatal("failed cleanup cleared localPauseIncomplete")
	}
	queued, err := s.admitTaskAfterTrapClear(task, strings.Repeat("e", 64))
	if err != nil || queued || calls < 2 || calls > 3 || task.localPauseIncomplete {
		t.Fatalf("cleanup recovery = queued:%v calls:%d flag:%v err:%v", queued, calls, task.localPauseIncomplete, err)
	}
}

func TestTrapStopBarrierBlocksExecutionWithoutPausedState(t *testing.T) {
	e := NewEngine(nil)
	if !e.beginTrapStop("42") {
		t.Fatal("first trap stop did not install the barrier")
	}
	if e.beginTrapStop("42") {
		t.Fatal("second trap stop replaced the active barrier")
	}
	defer e.endTrapStop("42")
	if e.IsPaused("42") {
		t.Fatal("trap stop incorrectly set the ordinary paused state")
	}
	if !e.isTrapStopping("42") {
		t.Fatal("trap stop barrier is not active")
	}
	if ctx := e.execContextFor(context.Background(), "42"); ctx.Err() == nil {
		t.Fatal("trap stop handed out a live execution context")
	}
}

func TestTrapDrainExcludesReportsWaitingOnContainment(t *testing.T) {
	e := NewEngine(nil)
	unlockFirst := e.lockTrapContainment("42")
	inflight := e.inflightCounter("42")
	atomic.AddInt64(inflight, 2)
	acquired := make(chan struct{})
	go func() {
		unlockSecond := e.lockTrapContainmentReport("42")
		close(acquired)
		unlockSecond()
	}()
	deadline := time.Now().Add(time.Second)
	for e.trapContainWaiterCounter("42").Load() == 0 {
		if time.Now().After(deadline) {
			unlockFirst()
			t.Fatal("second report did not wait on containment")
		}
		time.Sleep(time.Millisecond)
	}
	if got := e.trapDrainCount("42", true); got != 0 {
		unlockFirst()
		t.Fatalf("blocked report counted toward drain: %d", got)
	}
	unlockFirst()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("second report did not acquire containment")
	}
}

func TestAdmissionRevalidatesStaleTrapHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("stale trap hold", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Status = "done" })
	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	s.engine.beginTrapStop(task.ID)

	if _, err := s.admitTask(task, "resume"); err != nil {
		t.Fatalf("stale trap hold blocked recovery: %v", err)
	}
	if s.engine.isTaskTrapHeld(task.ID) || s.engine.isTrapStopping(task.ID) {
		t.Fatal("admission retained stale trap containment")
	}
}

func TestArtifactFactPauseRequiresExplicitAdmission(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("artifact fact pause", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "running"); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("f", 64)
	if _, inserted, err := task.Store.AddArtifactTrapFact(map[string]any{
		"summary": "explicit malicious artifact", "trap_sha256": hash,
	}, "worker", nil); err != nil || !inserted {
		t.Fatalf("record fact trap: inserted=%v err=%v", inserted, err)
	}

	err = m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false, false, false)
	if err == nil {
		t.Fatal("automatic admission lifted an artifact-trap pause")
	}
	if err := m.pg.SetStatus(taskID, "done"); err == nil {
		t.Fatal("terminal status overwrote an active artifact-trap pause")
	}
	if _, err := m.SetTaskStatusGuarded(task.ID, "timeout", db.EndReasonBudget); err == nil {
		t.Fatal("guarded terminal status overwrote an active artifact-trap pause")
	}
	if err := m.applyTaskAdmission(task.ID, "running", "running", false, "resume", false, true, admissionChecks{requirePaused: true}); err != nil {
		t.Fatalf("explicit operator admission was refused: %v", err)
	}
	// The digest remains blocked, but the old fact must not pause the next
	// admission after an operator has resumed this task.
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false, false, false); err != nil {
		t.Fatalf("admission after explicit resume: %v", err)
	}
	if err := m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatalf("status update after explicit resume: %v", err)
	}
}

func TestAdmitDoneTaskWithOpenGoalKeepsArtifactTrapPause(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	if _, err := task.Store.AddGoal(map[string]any{"text": "reopened goal"}, "human"); err != nil {
		t.Fatal(err)
	}
	if err := g.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, inserted, err := task.Store.AddArtifactTrapFact(map[string]any{
		"summary": "flagged artifact", "trap_sha256": strings.Repeat("a", 64),
	}, "worker", nil); err != nil || !inserted {
		t.Fatalf("record fact trap: inserted=%v err=%v", inserted, err)
	}

	_, err := g.s.admitDoneTaskWithOpenGoal(task)
	if err == nil || !strings.Contains(err.Error(), "paused by an artifact trap") {
		t.Fatalf("resume with an open goal returned %v, want artifact pause refusal", err)
	}
	if err := g.m.ApplyTaskAdmission(task.ID, "done", "running", false, "resume", false, true, true); err == nil {
		t.Fatal("admission UPDATE lifted the artifact pause when given an open goal")
	}
	var status string
	var paused bool
	if err := g.m.pg.QueryRow("SELECT status, paused FROM tasks WHERE id=$1", parseTaskIDForTrap(task.ID)).Scan(&status, &paused); err != nil {
		t.Fatal(err)
	}
	if status != "done" || !paused {
		t.Fatalf("task status=%q paused=%v, want done and paused", status, paused)
	}
}

func TestAdmissionWaitingOnTrapContainmentIsOutsideDrain(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("admission awaiting containment", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, _, err := m.pg.RecordTaskTrapAndStop(parseTaskIDForTrap(task.ID), strings.Repeat("a", 64), "", "pending review", "worker", nil); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	s.engine.holdTaskTrap(task.ID)
	unlock := sync.OnceFunc(s.engine.lockTrapContainment(task.ID))
	defer unlock()

	started := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		close(started)
		_, err := s.admitTask(task, "bootstrap")
		result <- err
	}()
	<-started
	select {
	case err := <-result:
		t.Fatalf("admission returned while containment was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if n := s.engine.trapDrainCount(task.ID, false); n != 0 {
		t.Errorf("admission waiting for containment added %d operation(s) to the drain", n)
	}

	unlock()
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "pending trap") {
			t.Fatalf("admission after containment returned %v, want pending trap", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("admission remained blocked after containment finished")
	}
}
