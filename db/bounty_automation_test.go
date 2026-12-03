package db

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBountyAutomationQueueIsDeduplicatedAndRecoversExpiredClaim(t *testing.T) {
	d, err := Open(scratchDSN(t, "bounty_auto_queue"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	row := BountyAutomationCandidate{Provider: "hackerone", ProgramID: "auto-test", Name: "Program", URL: "https://hackerone.com/auto-test"}
	if err := d.UpsertBountyAutomationCandidates(ctx, []BountyAutomationCandidate{row, row}); err != nil {
		t.Fatal(err)
	}
	rows, err := d.ListBountyAutomationCandidates(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("deduplicated queue rows = %d, err=%v", len(rows), err)
	}
	if err := d.UpdateBountyAutomationCandidate(ctx, BountyAutomationCandidate{Provider: row.Provider, ProgramID: row.ProgramID, Status: "ready", ScopeHash: "scope-v1", Target: "api.example.org", Details: []byte(`{"policy":"explicit"}`)}); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimBountyAutomationCandidate(ctx, row.Provider, row.ProgramID)
	if err != nil || !claimed {
		t.Fatalf("first claim = %v, err=%v", claimed, err)
	}
	claimed, err = d.ClaimBountyAutomationCandidate(ctx, row.Provider, row.ProgramID)
	if err != nil || claimed {
		t.Fatalf("duplicate claim = %v, err=%v", claimed, err)
	}
	if err := d.UpdateBountyAutomationCandidate(ctx, BountyAutomationCandidate{Provider: row.Provider, ProgramID: row.ProgramID, Status: "ready", ScopeHash: "scope-v1", Target: "api.example.org", Details: []byte(`{"policy":"stale refresh"}`)}); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListBountyAutomationCandidates(ctx, 10)
	if err != nil || len(rows) != 1 || rows[0].Status != "starting" {
		t.Fatalf("stale refresh must not overwrite claimed state: rows=%+v err=%v", rows, err)
	}
	if _, err := d.Exec(`UPDATE bounty_automation_queue SET lease_until=now()-interval '1 second' WHERE provider=$1 AND program_id=$2`, row.Provider, row.ProgramID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverBountyAutomationQueue(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListBountyAutomationCandidates(ctx, 10)
	if err != nil || len(rows) != 1 || rows[0].Status != "ready" {
		t.Fatalf("recovered queue = %+v, err=%v", rows, err)
	}
}

func TestBountyAutomationCandidateListIsFIFO(t *testing.T) {
	d, err := Open(scratchDSN(t, "bounty_auto_fifo"))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()
	rows := []BountyAutomationCandidate{
		{Provider: "bugcrowd", ProgramID: "newer", Name: "Newer"},
		{Provider: "hackerone", ProgramID: "same-b", Name: "Same B"},
		{Provider: "hackerone", ProgramID: "older", Name: "Older"},
		{Provider: "hackerone", ProgramID: "same-a", Name: "Same A"},
	}
	if err := d.UpsertBountyAutomationCandidates(ctx, rows); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE bounty_automation_queue SET discovered_at=CASE program_id
WHEN 'older' THEN '2026-01-01T00:00:00Z'::timestamptz
WHEN 'same-a' THEN '2026-01-02T00:00:00Z'::timestamptz
WHEN 'same-b' THEN '2026-01-02T00:00:00Z'::timestamptz
ELSE '2026-01-03T00:00:00Z'::timestamptz END`); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListBountyAutomationCandidates(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"older", "same-a", "same-b", "newer"}
	if len(got) != len(want) {
		t.Fatalf("candidate count = %d, want %d", len(got), len(want))
	}
	for i, id := range want {
		if got[i].ProgramID != id {
			t.Errorf("candidate[%d] = %q, want FIFO entry %q", i, got[i].ProgramID, id)
		}
	}
}

func TestBountyAdmissionLockSerializesReservationsAcrossDBHandles(t *testing.T) {
	dsn := scratchDSN(t, "bounty_auto_admission")
	d1, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d1.Close()
	d2, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	ctx := context.Background()
	const existing = 2
	const contenders = 2
	gate := true
	reservedTasks := make([]int64, 0, contenders)
	for i := 0; i < existing+contenders; i++ {
		task, err := d1.CreateTaskWithOptions(fmt.Sprintf("bounty admission %d", i), "test", TaskCreateOptions{TargetGate: &gate})
		if err != nil {
			t.Fatal(err)
		}
		if i < existing {
			if err := d1.SaveBountyTask(ctx, BountyTask{TaskID: task.ID, Provider: "hackerone", ProgramID: fmt.Sprintf("existing-%d", i), ProgramName: "Test", ApprovedHost: "test.example", ScopeHash: "scope", ScopeSnapshot: []byte(`{"scope":[]}`)}); err != nil {
				t.Fatal(err)
			}
		} else {
			reservedTasks = append(reservedTasks, task.ID)
		}
	}
	start := make(chan struct{})
	var admitted atomic.Int32
	var wg sync.WaitGroup
	for i, database := range []*DB{d1, d2} {
		wg.Add(1)
		go func(i int, database *DB) {
			defer wg.Done()
			<-start
			if err := database.WithBountyAutomationAdmissionLock(ctx, func() error {
				count, err := database.BountyTaskSlotCount(ctx)
				if err != nil || count >= 3 {
					return err
				}
				if err := database.SaveBountyTask(ctx, BountyTask{TaskID: reservedTasks[i], Provider: "bugcrowd", ProgramID: fmt.Sprintf("contender-%d", i), ProgramName: "Test", ApprovedHost: "test.example", ScopeHash: "scope", ScopeSnapshot: []byte(`{"scope":[]}`)}); err != nil {
					return err
				}
				admitted.Add(1)
				return nil
			}); err != nil {
				t.Errorf("reservation %d: %v", i, err)
			}
		}(i, database)
	}
	close(start)
	wg.Wait()
	if got := admitted.Load(); got != 1 {
		t.Fatalf("admitted reservations = %d, want one remaining global slot", got)
	}
	if got, err := d1.BountyTaskSlotCount(ctx); err != nil || got != 3 {
		t.Fatalf("bounty task slots = %d, err=%v; want exactly 3", got, err)
	}
}
