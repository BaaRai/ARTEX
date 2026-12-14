package db

import "testing"

// Archiving deletes a task's findings, which cascades to finding_validations:
// the archive must carry them, or a restored finding loses the validation the
// confirmed-gate reads.
func TestArchiveRestoreKeepsFindingValidations(t *testing.T) {
	d := openTargetDB(t)
	task := newPausedArchiveTask(t, d, "validation archive restore")
	fid, err := d.AddFinding(task.ID, 0, "XSS", "validated finding", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_validations(finding_id,vulnclass,outcome,detail) VALUES ($1,'xss','confirmed','{"stable":true}')`, fid); err != nil {
		t.Fatal(err)
	}
	jobID, snapshot := archiveForRestore(t, d, task.ID)
	if _, err := d.RestoreTaskArchive(jobID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM finding_validations WHERE finding_id=$1 AND outcome='confirmed' AND detail->>'stable'='true'`, fid).Scan(&n); err != nil || n != 1 {
		t.Fatalf("restored validations = %d, %v; want the archived one", n, err)
	}
}
