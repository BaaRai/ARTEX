package db

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// A finding_admin metadata edit must not be acknowledged after the archive
// snapshot captured the finding: compaction deletes the live rows and
// restore would bring back the snapshot's severity/verification, silently
// discarding the acknowledged edit. Like evidence and CVSS writes, the
// gated severity and verification writes are rejected while the task has
// a non-failed archive; a failed archive keeps the live rows
// authoritative, so the edits are allowed again.
func TestFindingAdminWritesRejectedWhileTaskArchiving(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("finding-admin-archive", "finding admin archive guard", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	// Medium severity: both writes below pass the severity gate, so the
	// archive state is the only thing that can reject them.
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "xss", Name: "original", Severity: "medium", Summary: "summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID
	before, err := d.GetFinding(fid)
	if err != nil || before == nil {
		t.Fatalf("GetFinding before archive: %+v, %v", before, err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(snapshot.Tables["findings"], []byte(`"severity":"medium"`)) {
		t.Fatalf("snapshot findings do not carry the old severity: %s", snapshot.Tables["findings"])
	}

	// Both gated writes are rejected during the active archive transition
	// instead of acknowledged-then-discarded.
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityLow); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("SetFindingSeverityGated during archive: err=%v, want ErrTaskArchiveState", err)
	}
	if err := d.ApplyAdminVerification(ctx, fid, VerificationFalsePositive, 0, "checked during archive"); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("ApplyAdminVerification during archive: err=%v, want ErrTaskArchiveState", err)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding after rejected writes: %+v, %v", f, err)
	}
	if f.Severity != before.Severity || f.VerificationStatus != before.VerificationStatus ||
		f.VerificationNote != before.VerificationNote || f.PoELevel != before.PoELevel {
		t.Fatalf("rejected writes changed the finding: severity=%q verification=%q note=%q poe=%d, want %q/%q/%q/%d",
			f.Severity, f.VerificationStatus, f.VerificationNote, f.PoELevel,
			before.Severity, before.VerificationStatus, before.VerificationNote, before.PoELevel)
	}
	var nodeSeverity string
	if err := d.QueryRow(`SELECT COALESCE(n.payload->>'severity','')
		FROM exploration_nodes n JOIN findings f ON f.node_id=n.id WHERE f.id=$1`, fid).Scan(&nodeSeverity); err != nil {
		t.Fatal(err)
	}
	if nodeSeverity != before.Severity {
		t.Fatalf("node payload severity = %q, want %q", nodeSeverity, before.Severity)
	}

	// A failed archive leaves the live rows authoritative: the same edits
	// are allowed again (and a retry re-snapshots them).
	if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, ArchiveFailed); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityLow); err != nil {
		t.Fatalf("SetFindingSeverityGated after failed archive: %v", err)
	}
	if err := d.ApplyAdminVerification(ctx, fid, VerificationFalsePositive, 0, "checked after failed archive"); err != nil {
		t.Fatalf("ApplyAdminVerification after failed archive: %v", err)
	}
	f, err = d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding after failed-archive writes: %+v, %v", f, err)
	}
	if f.Severity != SeverityLow || f.VerificationStatus != VerificationFalsePositive ||
		f.VerificationNote != "checked after failed archive" {
		t.Fatalf("finding after failed-archive writes: severity=%q verification=%q note=%q",
			f.Severity, f.VerificationStatus, f.VerificationNote)
	}
}
