package db

import (
	"fmt"
	"testing"
	"time"
)

func TestCampaignPersistenceAndGuards(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	created, targets, err := d.CreateCampaign(Campaign{
		Name:        fmt.Sprintf("campaign-test-%d", time.Now().UnixNano()),
		Description: "desc", Goal: "goal", TargetGate: true,
		StaggerSeconds: 120, MaxConcurrent: 2,
		PerTargetBudgetMicros: 5_000_000, CampaignBudgetMicros: 9_000_000,
	}, []CampaignTarget{
		{Target: "a.example.com", ScopeKind: "subdomain", ScopeValue: "a.example.com", State: "pending"},
		{Target: "*.example.com", State: "blocked", Error: "wildcard"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM campaigns WHERE id=$1`, created.ID) })
	if created.Status != "draft" || len(targets) != 2 || targets[1].State != "blocked" {
		t.Fatalf("created=%+v targets=%+v", created, targets)
	}

	got, err := d.GetCampaign(created.ID)
	if err != nil || got.PerTargetBudgetMicros != 5_000_000 || got.MaxConcurrent != 2 {
		t.Fatalf("get=%+v err=%v", got, err)
	}
	if _, err := d.GetCampaign(created.ID + 1_000_000_000); err != ErrCampaignNotFound {
		t.Fatalf("missing campaign err=%v, want ErrCampaignNotFound", err)
	}

	// Status transitions are guarded by source state.
	won, err := d.SetCampaignStatus(created.ID, "paused", "operator", "running")
	if err != nil || won {
		t.Fatalf("pause from draft won=%v err=%v, want no transition", won, err)
	}
	won, err = d.SetCampaignStatus(created.ID, "running", "", "draft")
	if err != nil || !won {
		t.Fatalf("start won=%v err=%v", won, err)
	}
	running, err := d.ListCampaignsByStatus("running")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range running {
		found = found || c.ID == created.ID
	}
	if !found {
		t.Fatal("running campaign not listed for the scheduler")
	}

	// Attach only applies to a pending/paused target.
	task, err := d.CreateTask("campaign target task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	attached, err := d.AttachCampaignTargetTask(targets[1].ID, task.ID)
	if err != nil || attached {
		t.Fatalf("attach to blocked target attached=%v err=%v, want refused", attached, err)
	}
	attached, err = d.AttachCampaignTargetTask(targets[0].ID, task.ID)
	if err != nil || !attached {
		t.Fatalf("attach to pending target attached=%v err=%v", attached, err)
	}
	attached, err = d.AttachCampaignTargetTask(targets[0].ID, task.ID)
	if err != nil || attached {
		t.Fatalf("second attach attached=%v err=%v, want refused", attached, err)
	}

	findings, err := d.CampaignFindingsByTask([]int64{task.ID})
	if err != nil || findings[task.ID] != 0 {
		t.Fatalf("findings=%v err=%v", findings, err)
	}
	if err := d.MarkCampaignAdmitted(created.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
}
