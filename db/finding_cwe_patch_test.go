package db

import (
	"context"
	"testing"
)

// The CWE id a reporter cited had no edit path: PatchFinding took a CVSS
// vector but not a CWE, so the id was write-once at report time and a wrong
// one could only be fixed by re-reporting. These cases pin the new field:
// setting it, clearing it, and mirroring it onto the exploration node the way
// the other patchable columns are mirrored.
func TestPatchFindingCWE(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	task, err := d.CreateTaskWithOptions("cwe-patch", "cwe patch", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test",
		VulnClass: "sqli", Name: "cited cwe", Severity: "high", Summary: "summary",
	})
	if err != nil {
		t.Fatal(err)
	}
	fid := rec.FindingID

	str := func(s string) *string { return &s }
	// A finding recorded without a cited id starts empty, not guessed from
	// its class.
	if f, err := d.GetFinding(fid); err != nil || f == nil || f.CWE != "" {
		t.Fatalf("finding before patch: %+v, %v; want CWE \"\"", f, err)
	}

	// The id is canonicalized before it is stored, so "cwe-89 " and "CWE-89"
	// land as the same value.
	if _, found, _, err := d.PatchFinding(ctx, fid, FindingPatch{CWE: str("cwe-89")}); err != nil || !found {
		t.Fatalf("PatchFinding: found=%v err=%v, want true, nil", found, err)
	}
	if f, err := d.GetFinding(fid); err != nil || f == nil || f.CWE != "CWE-89" {
		t.Fatalf("finding after patch: %+v, %v; want CWE-89", f, err)
	}

	// The per-task Findings tab reads the node payload, not the findings
	// table, so the mirror has to move with it.
	var nodeCWE string
	if err := d.QueryRow(`SELECT COALESCE(n.payload->>'cwe','')
		FROM exploration_nodes n JOIN findings f ON f.node_id=n.id WHERE f.id=$1`, fid).Scan(&nodeCWE); err != nil {
		t.Fatal(err)
	}
	if nodeCWE != "CWE-89" {
		t.Fatalf("node payload cwe = %q, want CWE-89", nodeCWE)
	}

	// "" clears the column, and drops the payload key entirely: a payload
	// with no "cwe" is what "never cited" looks like.
	if _, found, _, err := d.PatchFinding(ctx, fid, FindingPatch{CWE: str("")}); err != nil || !found {
		t.Fatalf("clearing PatchFinding: found=%v err=%v, want true, nil", found, err)
	}
	if f, err := d.GetFinding(fid); err != nil || f == nil || f.CWE != "" {
		t.Fatalf("finding after clear: %+v, %v; want CWE \"\"", f, err)
	}
	var hasKey bool
	if err := d.QueryRow(`SELECT (n.payload ? 'cwe')
		FROM exploration_nodes n JOIN findings f ON f.node_id=n.id WHERE f.id=$1`, fid).Scan(&hasKey); err != nil {
		t.Fatal(err)
	}
	if hasKey {
		t.Fatal("cleared CWE left a \"cwe\" key in the node payload")
	}

	// Only ids the embedded catalog resolves are stored, in canonical form.
	// An id outside the catalog (the pack tops out at CWE-1478) reaches the
	// column untouched here: CanonicalCWE returns "" and the field stays as
	// the caller set it, so nothing is silently blanked. The HTTP handler
	// answers 400 for that input, so an operator editing by hand hears about
	// it; a direct db caller gets the value it passed.
	if _, found, _, err := d.PatchFinding(ctx, fid, FindingPatch{CWE: str("CWE-99999")}); err != nil || !found {
		t.Fatalf("PatchFinding off-catalog CWE: found=%v err=%v, want true, nil", found, err)
	}
	if f, err := d.GetFinding(fid); err != nil || f == nil || f.CWE != "CWE-99999" {
		t.Fatalf("finding after off-catalog patch: %+v, %v; want CWE-99999 stored verbatim", f, err)
	}

	// A CWE edit is not gated by the task archive the way a CVSS edit is:
	// the cited id is not part of any derived score, so a snapshot holding
	// the old id restores it rather than discarding an acknowledged edit.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchive(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, found, _, err := d.PatchFinding(ctx, fid, FindingPatch{CWE: str("CWE-89")}); err != nil || !found {
		t.Fatalf("PatchFinding during archive: found=%v err=%v, want true, nil (not ErrTaskArchiveState)", found, err)
	}
	if f, err := d.GetFinding(fid); err != nil || f == nil || f.CWE != "CWE-89" {
		t.Fatalf("finding after in-archive patch: %+v, %v; want CWE-89", f, err)
	}
}
