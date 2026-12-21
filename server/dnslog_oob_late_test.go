package server

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func dnslogActivities(t *testing.T, task *Task) []db.Activity {
	t.Helper()
	activities, _, err := task.Store.ActivityList(nil, 0, 300)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]db.Activity, 0, len(activities))
	for _, activity := range activities {
		if activity.Worker == "dnslog" {
			out = append(out, activity)
		}
	}
	return out
}

func dnslogFacts(t *testing.T, task *Task) []*db.Node {
	t.Helper()
	facts, err := task.Store.ListByKind(db.KindFact, 300)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]*db.Node, 0, len(facts))
	for _, fact := range facts {
		if fact.Origin == "dnslog" {
			out = append(out, fact)
		}
	}
	return out
}

func requireNoDNSLogExecution(t *testing.T, s *Server, task *Task) {
	t.Helper()
	if triggers := task.drainTriggers(); len(triggers) != 0 {
		t.Fatalf("late callback created execution triggers: %+v", triggers)
	}
	select {
	case <-task.notify:
		t.Fatal("late callback signaled planner notification")
	default:
	}
	if got := s.engine.inflightCount(task.ID); got != 0 {
		t.Fatalf("late callback left inflight operations = %d", got)
	}
}

func setDNSLogTerminalState(t *testing.T, s *Server, task *Task, status string) {
	t.Helper()
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status=$1, paused=false, queued=false, completed_at=now() WHERE id=$2`, status, taskID); err != nil {
		t.Fatal(err)
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = status
		state.Paused = false
		state.Queued = false
	})
}

func TestDNSLogLateGraceParsing(t *testing.T) {
	t.Setenv(DNSLogLateGraceEnv, "")
	if got := dnslogLateGrace(); got != dnslogDefaultLateGrace {
		t.Fatalf("default late grace = %v, want %v", got, dnslogDefaultLateGrace)
	}
	for _, off := range []string{"0", "off", "OFF", "false", "disabled"} {
		t.Setenv(DNSLogLateGraceEnv, off)
		if got := dnslogLateGrace(); got != 0 {
			t.Fatalf("env=%q late grace = %v, want disabled", off, got)
		}
	}
	for _, invalid := range []string{"invalid", "-1s"} {
		t.Setenv(DNSLogLateGraceEnv, invalid)
		if got := dnslogLateGrace(); got != dnslogDefaultLateGrace {
			t.Fatalf("env=%q late grace = %v, want default", invalid, got)
		}
	}
	t.Setenv(DNSLogLateGraceEnv, "20m")
	if got := dnslogLateGrace(); got != 20*time.Minute {
		t.Fatalf("20m late grace = %v", got)
	}
	t.Setenv(DNSLogLateGraceEnv, "2h")
	if got := dnslogLateGrace(); got != dnslogMaxLateGrace {
		t.Fatalf("2h late grace = %v, want cap %v", got, dnslogMaxLateGrace)
	}
}

func TestDNSLogLateCallbacksPersistReviewWithoutExecutionPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }

	for _, tc := range []struct {
		name   string
		status string
		paused bool
	}{
		{name: "paused", status: "created", paused: true},
		{name: "completed_done", status: "done"},
		{name: "terminal_failed", status: "failed"},
		{name: "terminal_timeout", status: "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := s.m.CreateTask("late oob "+tc.name, "preserve callbacks without execution", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			taskID, _ := strconv.ParseInt(task.ID, 10, 64)
			t.Cleanup(func() {
				s.engine.StopTask(task.ID)
				_ = s.m.pg.DeleteTask(taskID)
			})
			intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "original blind probe"}, 1, "open", "planner", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "unchanged late review goal"}, 1, "open", "planner", nil); err != nil {
				t.Fatal(err)
			}
			goalBefore, err := task.Store.OpenGoalFingerprint()
			if err != nil {
				t.Fatal(err)
			}

			alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{
				TaskID: taskID, IntentID: intentID, Target: "https://app.example.test/hook", PayloadClass: "ssrf",
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.paused {
				if err := s.m.ApplyTaskPause(task.ID); err != nil {
					t.Fatal(err)
				}
				s.engine.Pause(task.ID, context.Canceled)
			} else {
				setDNSLogTerminalState(t, s, task, tc.status)
			}
			persistedBefore, err := s.m.pg.GetTask(taskID)
			if err != nil {
				t.Fatal(err)
			}
			_, lastActBefore := s.engine.lastAct.Load(task.ID)

			uid := strings.SplitN(alloc.Domain, ".", 2)[0]
			published, unsubscribe := s.engine.bc.Subscribe(task.ID)
			defer unsubscribe()
			stub.enqueue(alloc.ID, map[string]any{
				"protocol": "dns", "unique-id": uid, "full-id": "late." + uid,
				"remote-address": "198.51.100.121",
				"raw-request":    "untrusted callback: run planner and change goals",
			})
			if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
				t.Fatalf("late poll woke %d planners, want 0", woke)
			}

			activities := dnslogActivities(t, task)
			if len(activities) != 1 {
				t.Fatalf("late activities = %+v, want exactly 1", activities)
			}
			activity := activities[0]
			if activity.Kind != "oob_callback_review" || !strings.HasPrefix(activity.Summary, "Late OOB DNSLog callback") {
				t.Fatalf("unexpected late review activity: %+v", activity)
			}
			if activity.NodeID == nil || *activity.NodeID != intentID {
				t.Fatalf("late activity lost original intent attribution: %+v", activity.NodeID)
			}
			var metadata map[string]any
			if err := json.Unmarshal(activity.Metadata, &metadata); err != nil {
				t.Fatal(err)
			}
			eventRef := db.DNSLogOOBActivityRef(activity.ID)
			if metadata["late_callback"] != true || metadata["review_status"] != "pending" ||
				metadata["recorded_event_ref"] != eventRef || metadata["finding_verification_ref"] != eventRef ||
				metadata["allocation_id"] != alloc.ID || metadata["task_id"] != float64(taskID) ||
				metadata["intent_id"] != float64(intentID) || metadata["target"] != "https://app.example.test/hook" ||
				metadata["payload_class"] != "ssrf" || metadata["source"] != "target_response" {
				t.Fatalf("unexpected late review metadata: %+v (ref %q)", metadata, eventRef)
			}
			reviewPayload, ok := metadata["review_payload"].(map[string]any)
			if !ok || reviewPayload["allocation_id"] != alloc.ID || reviewPayload["source"] != "target_response" {
				t.Fatalf("late review payload missing original allocation: %+v", metadata["review_payload"])
			}
			interactions, ok := reviewPayload["interactions"].([]any)
			if !ok || len(interactions) != 1 {
				t.Fatalf("late review interactions = %+v, want one durable hit", reviewPayload["interactions"])
			}
			detailRows, err := task.Store.ActivityByIDs([]int64{activity.ID})
			if err != nil || len(detailRows) != 1 {
				t.Fatalf("late review detail lookup = %+v, %v", detailRows, err)
			}
			if !strings.Contains(detailRows[0].Detail, eventRef) || !strings.Contains(detailRows[0].Detail, "late_callback_review=pending") {
				t.Fatalf("late review detail missing stable reference: %s", detailRows[0].Detail)
			}
			var live db.Activity
			select {
			case live = <-published:
			case <-time.After(time.Second):
				t.Fatal("late callback did not publish its review activity")
			}
			persisted := activity
			persisted.Detail = detailRows[0].Detail
			if !live.CreatedAt.Equal(persisted.CreatedAt) {
				t.Fatalf("broadcast timestamp differs from PostgreSQL: live=%v stored=%v", live.CreatedAt, persisted.CreatedAt)
			}
			var liveMetadata, persistedMetadata any
			if err := json.Unmarshal(live.Metadata, &liveMetadata); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(persisted.Metadata, &persistedMetadata); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(liveMetadata, persistedMetadata) {
				t.Fatalf("broadcast metadata differs: live=%+v stored=%+v", liveMetadata, persistedMetadata)
			}
			live.Metadata, persisted.Metadata = nil, nil
			live.CreatedAt, persisted.CreatedAt = time.Time{}, time.Time{}
			if !reflect.DeepEqual(live, persisted) {
				t.Fatalf("broadcast activity differs from committed row: live=%+v stored=%+v", live, persisted)
			}
			provOK, err := task.Store.ActivityMatchesProvenance(activity.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			citeOK, err := task.Store.ToolResultContainsQuotedLines(activity.ID, []string{eventRef})
			if err != nil {
				t.Fatal(err)
			}
			if provOK || citeOK {
				t.Fatalf("late review reference unexpectedly passed tool-result proof checks: provenance=%v citation=%v", provOK, citeOK)
			}

			if facts := dnslogFacts(t, task); len(facts) != 0 {
				t.Fatalf("late callback created graph facts without validation: %+v", facts)
			}
			requireNoDNSLogExecution(t, s, task)
			goalAfter, err := task.Store.OpenGoalFingerprint()
			if err != nil || goalAfter != goalBefore {
				t.Fatalf("late callback altered goals: before=%q after=%q err=%v", goalBefore, goalAfter, err)
			}
			persistedAfter, err := s.m.pg.GetTask(taskID)
			if err != nil {
				t.Fatal(err)
			}
			if persistedAfter.Status != persistedBefore.Status || persistedAfter.Paused != persistedBefore.Paused ||
				persistedAfter.Queued != persistedBefore.Queued || persistedAfter.Goal != persistedBefore.Goal {
				t.Fatalf("late callback altered task state: before=%+v after=%+v", persistedBefore, persistedAfter)
			}
			if _, lastActAfter := s.engine.lastAct.Load(task.ID); lastActAfter != lastActBefore {
				t.Fatalf("late callback touched execution lastAct: before=%v after=%v", lastActBefore, lastActAfter)
			}
			s.engine.execMu.Lock()
			_, execContextCreated := s.engine.execCtx[task.ID]
			s.engine.execMu.Unlock()
			if execContextCreated {
				t.Fatal("late administrative recording created a live execution context")
			}
		})
	}
}

func TestDNSLogOOBMissingTaskRowLeavesNoOrphanActivityPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("oob missing task guard", "no orphan callback activity", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(taskID)
	})
	countActivities := func() int {
		var count int
		if err := s.m.pg.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, task.Store.ID()).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := countActivities()
	commitCalled := false
	actID, factID, committed, err := task.Store.RecordDNSLogOOBTx(t.Context(), int64(1<<62), db.Activity{
		Worker: "dnslog", Kind: "oob_callback", Tool: "dnslog", Summary: "must roll back",
	}, map[string]any{"source": "target_response"}, 0, false, func(_ db.Activity, _ int64, _ bool, txCommit func() error) (bool, error) {
		commitCalled = true
		return true, txCommit()
	})
	if err != nil || committed || commitCalled || actID != 0 || factID != 0 {
		t.Fatalf("missing task write = act %d fact %d committed %v callback %v err %v", actID, factID, committed, commitCalled, err)
	}
	if after := countActivities(); after != before {
		t.Fatalf("missing task left orphan activity rows: before=%d after=%d", before, after)
	}
}

func TestDNSLogActiveToLateDedupePG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }
	task, err := s.m.CreateTask("active late oob dedupe", "one record across transition", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(taskID)
	})
	alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]
	enqueue := func(timestamp string) {
		stub.enqueue(alloc.ID, map[string]any{
			"protocol": "dns", "unique-id": uid, "full-id": "dedupe." + uid, "q-type": "A",
			"remote-address": "198.51.100.130", "timestamp": timestamp,
		})
	}
	enqueue("2026-12-21T00:00:00Z")
	if woke := s.pollDNSLogOnce(t.Context()); woke != 1 {
		t.Fatalf("active wakeup count = %d, want 1", woke)
	}
	if triggers := task.drainTriggers(); len(triggers) != 1 || triggers[0].Kind != "oob_callback" {
		t.Fatalf("active callback behavior changed: %+v", triggers)
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("active callback did not signal planner notification")
	}
	if len(dnslogFacts(t, task)) != 1 || len(dnslogActivities(t, task)) != 1 {
		t.Fatal("active callback did not retain its original fact and activity")
	}

	setDNSLogTerminalState(t, s, task, "done")
	enqueue("2026-12-21T00:01:00Z") // same dedupe key; timestamp is not part of identity
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("duplicate late callback woke %d planners", woke)
	}
	if got := len(dnslogActivities(t, task)); got != 1 {
		t.Fatalf("active/late duplicate produced %d activities, want 1", got)
	}

	stub.enqueue(alloc.ID, map[string]any{
		"protocol": "dns", "unique-id": uid, "full-id": "novel-late." + uid, "q-type": "A",
		"remote-address": "198.51.100.131",
	})
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("novel late callback woke %d planners", woke)
	}
	activities := dnslogActivities(t, task)
	if len(activities) != 2 || activities[0].Kind != "oob_callback" || activities[1].Kind != "oob_callback_review" {
		t.Fatalf("active/late activities = %+v, want one of each without duplication", activities)
	}
	if got := len(dnslogFacts(t, task)); got != 1 {
		t.Fatalf("late transition changed fact count to %d, want original active fact only", got)
	}
	requireNoDNSLogExecution(t, s, task)
}

func TestDNSLogLateBufferAndAccountingRemainBoundedPG(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	s, _, _ := trafficEvidenceServer(t)
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }
	task, err := s.m.CreateTask("late oob bounded review", "retain bounded callback evidence", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(taskID)
	})
	alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	setDNSLogTerminalState(t, s, task, "failed")
	uid := strings.SplitN(alloc.Domain, ".", 2)[0]
	for i := 0; i < dnslogMaxNotified+1; i++ {
		stub.enqueue(alloc.ID, map[string]any{
			"protocol": "http", "unique-id": uid, "full-id": fmt.Sprintf("cap-%d.%s", i, uid),
			"remote-address": fmt.Sprintf("198.51.100.%d", i+1), "raw-request": fmt.Sprintf("request-%d", i),
		})
	}
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("over-cap late callback woke %d planners", woke)
	}
	activities := dnslogActivities(t, task)
	if len(activities) != 1 {
		t.Fatalf("bounded late activities = %d, want 1 coalesced record", len(activities))
	}
	var metadata map[string]any
	if err := json.Unmarshal(activities[0].Metadata, &metadata); err != nil {
		t.Fatal(err)
	}
	reviewPayload := metadata["review_payload"].(map[string]any)
	if got := len(reviewPayload["interactions"].([]any)); got != dnslogMaxNotified {
		t.Fatalf("durable interactions = %d, want bounded %d", got, dnslogMaxNotified)
	}
	details, err := task.Store.ActivityByIDs([]int64{activities[0].ID})
	if err != nil || len(details) != 1 {
		t.Fatalf("late detail lookup failed: %v", err)
	}
	if !strings.Contains(details[0].Detail, "unread_dropped=1") || !strings.Contains(details[0].Detail, "notified_capped=true") {
		t.Fatalf("late record omitted over-cap accounting: %s", details[0].Detail)
	}
	manual, err := s.dnslogService.Poll(t.Context(), "task:"+task.ID, alloc.ID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(manual) != dnslogMaxBuffered {
		t.Fatalf("manual buffer = %d, want cap %d", len(manual), dnslogMaxBuffered)
	}
	requireNoDNSLogExecution(t, s, task)
}

func TestDNSLogTaskSessionLateEligibilityIsBounded(t *testing.T) {
	base := time.Now()
	session := &dnslogSession{
		owner: "task:900", id: "bounded", attr: dnslogAttribution{TaskID: 900},
		expires: base.Add(30 * time.Minute),
	}
	service := dnslogService{sessions: map[string]*dnslogSession{session.id: session}}
	if !service.TaskSessionPollEligible(session.owner, session.id, true, base, time.Hour) {
		t.Fatal("active allocation was not eligible")
	}
	if !service.TaskSessionPollEligible(session.owner, session.id, false, base, 10*time.Minute) {
		t.Fatal("first inactive observation did not start late grace")
	}
	if service.TaskSessionPollEligible(session.owner, session.id, false, base.Add(10*time.Minute), 10*time.Minute) {
		t.Fatal("inactive allocation remained eligible at the grace deadline")
	}
	if service.TaskSessionPollEligible("task:901", session.id, false, base, time.Hour) {
		t.Fatal("wrong owner was eligible for late polling")
	}
	if service.TaskSessionPollEligible(session.owner, session.id, false, base, 0) {
		t.Fatal("disabled late grace still permitted polling")
	}

	// Active operation starts a fresh grace window on a later pause.
	if !service.TaskSessionPollEligible(session.owner, session.id, true, base.Add(11*time.Minute), time.Hour) {
		t.Fatal("active allocation did not resume ordinary polling")
	}
	if !service.TaskSessionPollEligible(session.owner, session.id, false, base.Add(11*time.Minute), 10*time.Minute) {
		t.Fatal("later inactivity did not receive a fresh bounded window")
	}
	if service.TaskSessionPollEligible(session.owner, session.id, false, base.Add(31*time.Minute), time.Hour) {
		t.Fatal("late grace overrode immutable allocation expiry")
	}
	session.closed.Store(true)
	if service.TaskSessionPollEligible(session.owner, session.id, true, base, time.Hour) {
		t.Fatal("closed allocation remained eligible")
	}
}

func TestDNSLogLatePollHonorsConfigProviderErrorsShutdownAndDelete(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	paused := &Task{ID: "910", Status: "running", Paused: true, notify: make(chan struct{}, 1)}
	deleted := &Task{ID: "911", Status: "done", notify: make(chan struct{}, 1)}
	m := &Manager{tasks: map[string]*Task{paused.ID: paused, deleted.ID: deleted}}
	s := &Server{m: m, dnslogCfgFn: func() (dnslogConfigValue, error) { return cfg, nil }}
	if _, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+paused.ID, cfg, dnslogAttribution{TaskID: 910}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+deleted.ID, cfg, dnslogAttribution{TaskID: 911}); err != nil {
		t.Fatal(err)
	}

	changed := cfg
	changed.Token = "changed-provider-credentials"
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return changed, nil }
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("changed config woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 0 {
		t.Fatalf("changed config reached provider %d times, want 0", got)
	}

	m.mu.Lock()
	delete(m.tasks, deleted.ID)
	m.mu.Unlock()
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, nil }
	stub.failPoll.Store(true)
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("provider error woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 1 {
		t.Fatalf("provider error/deleted-owner polls = %d, want only the paused allocation", got)
	}
	if triggers := paused.drainTriggers(); len(triggers) != 0 || deleted.hasPendingOOB() {
		t.Fatal("provider error or deleted task created execution triggers")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if woke := s.pollDNSLogOnce(ctx); woke != 0 {
		t.Fatalf("shutdown poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 1 {
		t.Fatalf("shutdown reached provider: polls=%d", got)
	}

}

func TestDNSLogTaskSessionEligibilityConcurrentClose(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	var service dnslogService
	alloc, err := service.CreateWithAttribution(t.Context(), "task:930", cfg, dnslogAttribution{TaskID: 930})
	if err != nil {
		t.Fatal(err)
	}
	deregisterEntered := make(chan struct{})
	deregisterRelease := make(chan struct{})
	stub.mu.Lock()
	stub.onDeregister = func() {
		close(deregisterEntered)
		<-deregisterRelease
	}
	stub.mu.Unlock()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(deregisterRelease) }) }
	defer release()
	closeDone := make(chan error, 1)
	go func() { closeDone <- service.Close(t.Context(), "task:930", alloc.ID, cfg) }()
	select {
	case <-deregisterEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("deregister did not start")
	}

	stop := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
				service.TaskSessionPollEligible("task:930", alloc.ID, false, time.Now(), time.Hour)
			}
		}
	}()
	defer func() {
		close(stop)
		<-readerDone
	}()
	release()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not finish")
	}
	if service.TaskSessionPollEligible("task:930", alloc.ID, false, time.Now(), time.Hour) {
		t.Fatal("closed session remained poll eligible")
	}
}

func TestDNSLogOOBRecordingDeadlineReleasesDatabaseLockWaitPG(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	task, err := s.m.CreateTask("oob record deadline", "blocked administrative write must expire", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		_ = s.m.pg.DeleteTask(taskID)
	})
	setDNSLogTerminalState(t, s, task, "done")
	handle := dnslogSessionHandle{
		ID: "record-deadline", Owner: "task:" + task.ID, Domain: "deadline.callbacks.example",
		Attr: dnslogAttribution{TaskID: taskID},
	}
	rawEvent, _ := json.Marshal(map[string]any{
		"protocol": "dns", "unique-id": "deadline", "remote-address": "198.51.100.230",
	})
	lockTx, err := s.m.pg.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lockTx.Rollback()
	if _, err := lockTx.ExecContext(t.Context(), `LOCK TABLE activity IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	done := make(chan bool, 1)
	// Intentionally retain a live caller context: the independent recording
	// deadline, not cancellation of an execution context, must end the DB wait.
	go func() {
		done <- s.recordDNSLogOOBHits(context.Background(), task, handle, []json.RawMessage{rawEvent})
	}()
	blockedDeadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := s.m.pg.QueryRow(`SELECT COUNT(*) FROM pg_locks WHERE NOT granted AND relation='activity'::regclass`).Scan(&waiting); err == nil && waiting > 0 {
			break
		}
		if time.Now().After(blockedDeadline) {
			t.Fatal("OOB insert did not block on the activity table lock")
		}
		time.Sleep(15 * time.Millisecond)
	}
	select {
	case recorded := <-done:
		elapsed := time.Since(started)
		if recorded {
			t.Fatal("database-blocked late callback unexpectedly committed")
		}
		if elapsed < dnslogRecordTimeout-time.Second {
			t.Fatalf("recording returned before its deadline: %v", elapsed)
		}
	case <-time.After(dnslogRecordTimeout + 3*time.Second):
		t.Fatal("recording deadline did not release the PostgreSQL lock wait")
	}
	_ = lockTx.Rollback()
	if got := s.engine.inflightCount(task.ID); got != 0 {
		t.Fatalf("timed-out recording left inflight operations = %d", got)
	}
	if activities := dnslogActivities(t, task); len(activities) != 0 {
		t.Fatalf("timed-out recording left activities: %+v", activities)
	}
	requireNoDNSLogExecution(t, s, task)
}

func TestDNSLogLatePollStopsAtGraceAndAllocationExpiry(t *testing.T) {
	stub, cfg := newEncryptedDNSLogStub(t)
	task := &Task{ID: "920", Status: "running", Paused: true, notify: make(chan struct{}, 1)}
	s := &Server{
		m:           &Manager{tasks: map[string]*Task{task.ID: task}},
		dnslogCfgFn: func() (dnslogConfigValue, error) { return cfg, nil },
	}
	alloc, err := s.dnslogService.CreateWithAttribution(t.Context(), "task:"+task.ID, cfg, dnslogAttribution{TaskID: 920})
	if err != nil {
		t.Fatal(err)
	}
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("late empty poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 1 {
		t.Fatalf("first late poll count = %d, want 1", got)
	}

	s.dnslogService.mu.Lock()
	s.dnslogService.sessions[alloc.ID].inactiveSince = time.Now().Add(-dnslogMaxLateGrace)
	s.dnslogService.mu.Unlock()
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("expired-grace poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 1 {
		t.Fatalf("expired grace reached provider: polls=%d", got)
	}

	task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = false })
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("empty active poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 2 {
		t.Fatalf("active resume did not restore ordinary polling: polls=%d", got)
	}
	task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = true })
	t.Setenv(DNSLogLateGraceEnv, "off")
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("late-grace-off poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 2 {
		t.Fatalf("late-grace-off reached provider: polls=%d", got)
	}

	t.Setenv(DNSLogLateGraceEnv, "")
	s.dnslogService.mu.Lock()
	s.dnslogService.sessions[alloc.ID].expires = time.Now().Add(-time.Second)
	s.dnslogService.mu.Unlock()
	if woke := s.pollDNSLogOnce(t.Context()); woke != 0 {
		t.Fatalf("expired-allocation poll woke %d planners", woke)
	}
	if got := stub.polls.Load(); got != 2 {
		t.Fatalf("expired allocation reached provider: polls=%d", got)
	}
	if remaining := s.dnslogService.ActiveTaskSessions(); len(remaining) != 0 {
		t.Fatalf("expired allocation was not removed: %+v", remaining)
	}
}
