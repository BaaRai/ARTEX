package server

import (
	"context"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// testCanaryServer boots a PG-backed Server + task fixture for the API tests.
// Ported from the canary route test with the canary-only cleanup dropped (the
// canary column and table land with the canary wave).
func testCanaryServer(t *testing.T) (*db.DB, *db.Task, *Server) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// The canary hook seals its source at rest; with TestMain's fixed env key no
	// key file is written.
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	task, err := pg.CreateTaskWithOptions(fmt.Sprintf("t-canary-route-%d", time.Now().UnixMilli()), "canary route fixture", db.TaskCreateOptions{})
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	idStr := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_ = pg.DeleteTask(task.ID)
		_ = pg.Close()
	})
	s := &Server{
		m:      &Manager{pg: pg, tasks: map[string]*Task{idStr: {ID: idStr}}},
		engine: NewEngine(nil),
		ctx:    context.Background(),
	}
	return pg, task, s
}
