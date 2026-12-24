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

	if created.CampaignBudgetMicros != 9_000_000 {
		t.Fatalf("created campaign_budget_micros=%d, want 9000000 (INSERT placeholder regression)", created.CampaignBudgetMicros)
	}
	got, err := d.GetCampaign(created.ID)
	if err != nil || got.PerTargetBudgetMicros != 5_000_000 || got.CampaignBudgetMicros != 9_000_000 || got.MaxConcurrent != 2 {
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
	attachedTargets, err := d.ListCampaignTargets(created.ID)
	if err != nil || len(attachedTargets) != 2 {
		t.Fatalf("targets=%+v err=%v", attachedTargets, err)
	}
	if attachedTargets[0].AccountingTaskID == nil || *attachedTargets[0].AccountingTaskID != task.ID ||
		!attachedTargets[0].AdmissionPending {
		t.Fatalf("attach must record accounting id + admission_pending: %+v", attachedTargets[0])
	}
	if err := d.SetCampaignTargetAdmissionPending(targets[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if pending, err := d.CampaignTargetAdmissionPending(task.ID); err != nil || pending {
		t.Fatalf("admission pending after clear=%v err=%v", pending, err)
	}

	// The deferred-stop outcome and the launched record round-trip, and
	// the admission gate reads them together with the campaign state.
	if err := d.SetCampaignTargetPausePendingState(targets[0].ID, "budget_exceeded"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCampaignTargetAdmissionPending(targets[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCampaignTargetAdmissionLaunched(targets[0].ID); err != nil {
		t.Fatal(err)
	}
	gate, err := d.CampaignTargetGateForTask(task.ID)
	if err != nil || gate == nil || !gate.AdmissionPending || !gate.AdmissionLaunched ||
		!gate.PausePending || gate.PausePendingState != "budget_exceeded" ||
		gate.CampaignStatus != "running" {
		t.Fatalf("gate=%+v err=%v, want launched admission + deferred budget stop", gate, err)
	}
	if gate, err := d.CampaignTargetGateForTask(task.ID + 1_000_000_000); err != nil || gate != nil {
		t.Fatalf("gate for non-campaign task=%+v err=%v, want nil", gate, err)
	}
	// Clearing the markers drops the outcome and the launched record.
	if err := d.SetCampaignTargetAdmissionPending(targets[0].ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCampaignTargetPausePending(targets[0].ID, false); err != nil {
		t.Fatal(err)
	}
	cleared, err := d.ListCampaignTargets(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cleared[0].AdmissionLaunched || cleared[0].PausePending || cleared[0].PausePendingState != "" {
		t.Fatalf("cleared target=%+v, want launched/outcome reset", cleared[0])
	}
	if err := d.SetCampaignTargetPausePending(targets[0].ID, true); err != nil {
		t.Fatal(err)
	}
	// Deleting the task nulls task_id (FK) but the accounting id survives,
	// so its retained llm_usage spend stays in the campaign totals.
	if _, err := d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	afterDelete, err := d.ListCampaignTargets(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterDelete[0].TaskID != nil {
		t.Fatalf("task_id after delete=%v, want nil", afterDelete[0].TaskID)
	}
	if id, ok := afterDelete[0].SpendTaskID(); !ok || id != task.ID {
		t.Fatalf("SpendTaskID after delete=%d,%v want %d,true", id, ok, task.ID)
	}

	// Pause-pending markers are listable for the scheduler retry loop.
	if err := d.SetCampaignTargetPausePending(targets[0].ID, true); err != nil {
		t.Fatal(err)
	}
	pendingCampaigns, err := d.ListCampaignsWithPendingPauses()
	if err != nil {
		t.Fatal(err)
	}
	foundPending := false
	for _, c := range pendingCampaigns {
		foundPending = foundPending || c.ID == created.ID
	}
	if !foundPending {
		t.Fatal("campaign with pause_pending target not listed")
	}

	// A retired admission marker (parked/terminal target, or cancelled
	// campaign) is listable for the scheduler retry loop; a live
	// running target's marker is not retired.
	if err := d.SetCampaignTargetAdmissionPending(targets[1].ID, true); err != nil {
		t.Fatal(err)
	}
	retiredCampaigns, err := d.ListCampaignsWithRetiredAdmissionMarkers()
	if err != nil {
		t.Fatal(err)
	}
	foundRetired := false
	for _, c := range retiredCampaigns {
		foundRetired = foundRetired || c.ID == created.ID
	}
	if !foundRetired {
		t.Fatal("campaign with blocked target's admission marker not listed as retired")
	}
	if err := d.SetCampaignTargetAdmissionPending(targets[1].ID, false); err != nil {
		t.Fatal(err)
	}
	retiredCampaigns, err = d.ListCampaignsWithRetiredAdmissionMarkers()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range retiredCampaigns {
		if c.ID == created.ID {
			t.Fatal("campaign listed as retired after its marker was cleared")
		}
	}
}

// Campaign admission creates its task durably paused and attached in the
// same transaction; a target that is no longer admissible rolls the whole
// creation back instead of leaving an orphan task.
func TestCampaignTaskCreationPausedAndAtomic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	created, targets, err := d.CreateCampaign(Campaign{
		Name:        fmt.Sprintf("campaign-atomic-%d", time.Now().UnixNano()),
		Description: "desc", Goal: "goal", MaxConcurrent: 1,
	}, []CampaignTarget{
		{Target: "a.example.com", ScopeKind: "subdomain", ScopeValue: "a.example.com", State: "pending"},
		{Target: "b.example.com", ScopeKind: "subdomain", ScopeValue: "b.example.com", State: "blocked", Error: "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM campaigns WHERE id=$1`, created.ID) })

	task, err := d.CreateTaskWithOptions("campaign task", "goal", TaskCreateOptions{
		StartPaused: true, CampaignTargetID: targets[0].ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })
	if !task.Paused {
		t.Fatalf("campaign task paused=%v, want durably paused at creation", task.Paused)
	}
	var paused bool
	var pausedAt *time.Time
	if err := d.QueryRow(`SELECT paused, paused_at FROM tasks WHERE id=$1`, task.ID).Scan(&paused, &pausedAt); err != nil {
		t.Fatal(err)
	}
	if !paused || pausedAt == nil {
		t.Fatalf("persisted paused=%v paused_at=%v, want true/non-nil", paused, pausedAt)
	}
	got, err := d.ListCampaignTargets(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].State != "running" || got[0].TaskID == nil || *got[0].TaskID != task.ID ||
		got[0].AccountingTaskID == nil || *got[0].AccountingTaskID != task.ID || !got[0].AdmissionPending {
		t.Fatalf("atomic attach target=%+v", got[0])
	}
	if pending, err := d.CampaignTargetAdmissionPending(task.ID); err != nil || !pending {
		t.Fatalf("admission pending=%v err=%v, want true", pending, err)
	}

	// Attaching to a blocked target must roll back: no task row remains.
	var before int
	if err := d.QueryRow(`SELECT COUNT(*) FROM tasks WHERE description='orphan-check'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateTaskWithOptions("orphan-check", "goal", TaskCreateOptions{
		StartPaused: true, CampaignTargetID: targets[1].ID,
	}); err != ErrCampaignTargetNotAdmissible {
		t.Fatalf("create for blocked target err=%v, want ErrCampaignTargetNotAdmissible", err)
	}
	var after int
	if err := d.QueryRow(`SELECT COUNT(*) FROM tasks WHERE description='orphan-check'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("orphan tasks before=%d after=%d, want rollback", before, after)
	}
}
