package server

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// An archive whose outcome cannot be proved must not keep the task's in-memory
// delete barrier. If the commit did land and a restore then completes in this
// process, a held barrier refuses the resume until the server restarts.
func TestArchiveUnknownOutcomeReleasesTheDeleteBarrier(t *testing.T) {
	s, task, id, _ := newArchiveSandboxFixture(t)
	s.sandboxMode = ""
	if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
		t.Fatal(err)
	}
	s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: "archive", commit: true, probeErr: errArchiveProbeLost}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("an unresolved archive outcome was reported as success")
	}
	if s.engine.IsDeleting(task.ID) {
		t.Fatal("the delete barrier is still held after the archive worker returned")
	}
	// Restoring or archiving this task id again must not be refused as "already
	// undergoing another archive or delete operation".
	if !s.beginTaskDelete(task.ID) {
		t.Fatal("the task is still marked as undergoing another archive or delete")
	}
	s.abortTaskDelete(task.ID)
}

// The traffic stage owns the shared write mutex and an open SQLite transaction.
// Leaving it open because the archive outcome is unknown stalls traffic
// recording for every task until a restart, so the unknown path has to release
// the live store while the archive package keeps the data recoverable.
func TestArchiveUnknownOutcomeReleasesTheTrafficStage(t *testing.T) {
	s, task, id, _ := newArchiveSandboxFixture(t)
	s.sandboxMode = ""
	host := fmt.Sprintf("unknown-release-%d.example.test", id)
	if _, err := s.m.Assets().UpsertHTTPService(pgdb.UpsertHTTPServiceReq{URL: "https://" + host, TaskID: id}); err != nil {
		t.Fatal(err)
	}
	tr, err := traffic.Open(filepath.Join(s.m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.m.traffic = tr
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "1-0001", 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, host+"/GET/1-0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
		t.Fatal(err)
	}
	s.archiveMutations = archiveMutationFault{DB: s.m.pg, op: "archive", commit: true, probeErr: errArchiveProbeLost}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("an unresolved archive outcome was reported as success")
	}
	released := make(chan error, 1)
	go func() { _, err := tr.DeleteHost("no-such-host.example.test"); released <- err }()
	select {
	case err := <-released:
		if err != nil {
			t.Fatalf("traffic store after an unresolved archive: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the traffic write lock is still held after the archive worker returned")
	}
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("exclusive traffic was discarded by the unresolved archive: count=%d err=%v", n, err)
	}
	_ = task
}
