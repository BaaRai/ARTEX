package db

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// Tests of the storage side of the automatic detection trigger (issue 92): the derived attempt number, the
// excluded statuses, the ingestion delay, the cap on automatic runs at claim time and the retest listing.

func (x *detLayer) auto(finding int64, retry bool) (*FindingDetection, bool, error) {
	x.t.Helper()
	run, _, created, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: finding, Path: "engine",
		TriggerKind: "auto", AutoNext: true, AutoRetry: retry, StartedByKind: "system", StartedBySubject: "detection_auto"})
	return run, created, err
}

func TestAutoDetectionAttemptIsDerivedAndBlockedAfterAFailure(t *testing.T) {
	x := newDetLayer(t, "auto_attempt")
	f := x.finding()
	run, created, err := x.auto(f, false)
	if err != nil || !created || run.TriggerKind != "auto" || run.AutoAttempt != 1 || run.StartedByKind != "system" {
		t.Fatalf("first automatic run: %+v created=%t err=%v", run, created, err)
	}
	// While it is active a second start answers with the same run, as for a manual start.
	again, created, err := x.auto(f, true)
	if err != nil || created || again.ID != run.ID {
		t.Fatalf("second start while active: %+v created=%t err=%v", again, created, err)
	}
	x.exec(`UPDATE finding_detections SET status='failed', finished_at=now() WHERE id=$1`, run.ID)
	// Block (the default): the failed attempt stays the only one.
	if _, _, err := x.auto(f, false); !errors.Is(err, ErrDetectionAutoRunExists) {
		t.Fatalf("block after a failure: err=%v", err)
	}
	// Retry: the next attempt, numbered 2.
	r2, created, err := x.auto(f, true)
	if err != nil || !created || r2.AutoAttempt != 2 {
		t.Fatalf("retry after a failure: %+v created=%t err=%v", r2, created, err)
	}
	x.exec(`UPDATE finding_detections SET status='completed', finished_at=now() WHERE id=$1`, r2.ID)
	if _, _, err := x.auto(f, true); !errors.Is(err, ErrDetectionAutoRunExists) {
		t.Fatalf("a completed automatic run is never repeated: err=%v", err)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id=$1 AND trigger_kind='auto'`, f); n != 2 {
		t.Fatalf("automatic runs = %d, want 2", n)
	}
}

func TestAutoDetectionSkipsExcludedStatusesButManualStartStaysOpen(t *testing.T) {
	x := newDetLayer(t, "auto_status")
	for _, st := range []string{FindingFalsePositive, FindingDuplicate, FindingIgnored} {
		f := x.finding()
		if _, err := x.d.SetFindingStatus(f, st); err != nil {
			t.Fatal(err)
		}
		if _, _, err := x.auto(f, false); !errors.Is(err, ErrDetectionAutoExcluded) {
			t.Fatalf("status %s: err=%v", st, err)
		}
		if n := x.count(`SELECT count(*) FROM finding_detections WHERE finding_id=$1`, f); n != 0 {
			t.Fatalf("status %s: %d runs written", st, n)
		}
		x.create(f, "engine") // the operator may still start one
	}
	f := x.finding()
	if _, err := x.d.SetFindingStatus(f, FindingFixed); err != nil {
		t.Fatal(err)
	}
	if _, created, err := x.auto(f, false); err != nil || !created {
		t.Fatalf("a fixed finding is not excluded: created=%t err=%v", created, err)
	}
}

func TestAutoDetectionNotBeforeKeepsTheRunUnclaimable(t *testing.T) {
	x := newDetLayer(t, "auto_not_before")
	f := x.finding()
	nb := time.Now().Add(time.Hour)
	run, _, created, err := x.d.CreateFindingDetection(x.ctx, CreateDetectionInput{FindingID: f, Path: "engine",
		TriggerKind: "auto", AutoNext: true, NotBefore: &nb})
	if err != nil || !created || run.NotBefore == nil || run.NotBefore.Sub(nb).Abs() > time.Second {
		t.Fatalf("create: %+v created=%t err=%v", run, created, err)
	}
	if c, err := x.d.ClaimFindingDetectionCapped(x.ctx, 1); err != nil || c != nil {
		t.Fatalf("a run before its not_before was claimed: %v %v", c, err)
	}
	x.exec(`UPDATE finding_detections SET not_before = now() - interval '1 second' WHERE id=$1`, run.ID)
	if c, err := x.d.ClaimFindingDetectionCapped(x.ctx, 1); err != nil || c == nil || c.ID != run.ID {
		t.Fatalf("a run after its not_before was not claimed: %v %v", c, err)
	}
}

func TestAutoDetectionCapHoldsUnderConcurrentClaimsAndLeavesManualRunsAlone(t *testing.T) {
	x := newDetLayer(t, "auto_cap")
	const autos, cap = 8, 2
	auto := map[int64]bool{}
	for range autos {
		run, created, err := x.auto(x.finding(), false)
		if err != nil || !created {
			t.Fatalf("auto: %v %v", created, err)
		}
		auto[run.ID] = true
	}
	manual := x.create(x.finding(), "engine") // queued behind eight automatic runs

	var wg sync.WaitGroup
	var mu sync.Mutex
	claimedAuto, claimedManual := 0, 0
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() {
			<-start
			c, err := x.d.ClaimFindingDetectionCapped(x.ctx, cap)
			if err != nil {
				t.Error(err)
				return
			}
			if c == nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if auto[c.ID] {
				claimedAuto++
			} else if c.ID == manual.ID {
				claimedManual++
			}
		})
	}
	close(start)
	wg.Wait()
	if claimedAuto != cap || claimedManual != 1 {
		t.Fatalf("claimed %d automatic and %d manual runs, want %d and 1", claimedAuto, claimedManual, cap)
	}
	if n := x.count(`SELECT count(*) FROM finding_detections WHERE trigger_kind='auto' AND status='running'`); n != cap {
		t.Fatalf("running automatic runs = %d, want %d", n, cap)
	}
	// A free slot is taken by the next automatic run, and only one.
	x.exec(`UPDATE finding_detections SET status='completed', finished_at=now() WHERE id = (SELECT min(id) FROM finding_detections WHERE trigger_kind='auto' AND status='running')`)
	if c, err := x.d.ClaimFindingDetectionCapped(x.ctx, cap); err != nil || c == nil || !auto[c.ID] {
		t.Fatalf("claim after a slot freed: %v %v", c, err)
	}
	if c, err := x.d.ClaimFindingDetectionCapped(x.ctx, cap); err != nil || c != nil {
		t.Fatalf("claim over the cap: %v %v", c, err)
	}
	// No cap (0) is the old behaviour.
	if c, err := x.d.ClaimFindingDetection(x.ctx); err != nil || c == nil {
		t.Fatalf("uncapped claim: %v %v", c, err)
	}
}

func TestAutoDetectionQueuedRunIsStoppedWhenItsFindingIsTriagedAway(t *testing.T) {
	x := newDetLayer(t, "auto_queued_triage")
	f, g := x.finding(), x.finding()
	queued, _, err := x.auto(f, false)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := x.auto(g, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.d.SetFindingStatus(f, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	c, err := x.d.ClaimFindingDetectionCapped(x.ctx, 2)
	if err != nil || c == nil || c.ID != other.ID {
		t.Fatalf("the claim must skip the triaged finding's run and take the next: %v %v", c, err)
	}
	if st, code := x.status(queued.ID), x.text(`SELECT end_code FROM finding_detections WHERE id=$1`, queued.ID); st != "stopped" || code != "finding_excluded" {
		t.Fatalf("queued run of a false positive: status=%s end_code=%s", st, code)
	}
}

func TestAutoDetectionRunCountsWithoutTask(t *testing.T) {
	x := newDetLayer(t, "auto_counts")
	if _, _, err := x.auto(x.finding(), false); err != nil {
		t.Fatal(err)
	}
	x.create(x.finding(), "engine") // a manual run is not counted
	c, err := x.d.DetectionAutoRunCounts(x.ctx, 0)
	if err != nil || c.Total != 1 || c.Pending != 1 || c.Running != 0 || len(c.Tasks) != 0 {
		t.Fatalf("counts: %+v %v", c, err)
	}
}

func TestReproducedRetestsSinceListsOnlyReproducedAndSettled(t *testing.T) {
	x := newDetLayer(t, "auto_retests")
	f := x.finding()
	ins := func(status, verdict, finished string) {
		x.exec(`INSERT INTO finding_retests(finding_id,status,verdict,snapshot,finished_at) VALUES ($1,$2,$3,'{}',`+finished+`)`, f, status, verdict)
	}
	ins("completed", "fixed", "now() - interval '1 minute'")
	ins("completed", "inconclusive", "now() - interval '1 minute'")
	ins("failed", "", "now() - interval '1 minute'")
	ins("completed", "reproduced", "now() - interval '30 seconds'")
	ins("completed", "reproduced", "now() - interval '10 seconds'")
	ins("completed", "reproduced", "now()") // not settled yet
	since := time.Now().Add(-time.Hour)
	got, err := x.d.ReproducedRetestsSince(x.ctx, since, 2*time.Second, 10)
	if err != nil || len(got) != 2 || got[0].FindingID != f || !got[0].FinishedAt.Before(got[1].FinishedAt) {
		t.Fatalf("reproduced retests: %+v %v", got, err)
	}
	if past, err := x.d.ReproducedRetestsSince(x.ctx, got[1].FinishedAt, 2*time.Second, 10); err != nil || len(past) != 0 {
		t.Fatalf("past the watermark: %+v %v", past, err)
	}
	if one, err := x.d.ReproducedRetestsSince(x.ctx, since, 2*time.Second, 1); err != nil || len(one) != 1 {
		t.Fatalf("limit: %+v %v", one, err)
	}
}
