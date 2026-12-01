package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A task with more than 1,000 findings used to lose the oldest ones in
// GET /api/report while the Confirmed findings total still looked complete.
func TestReportIncludesFindingsPastTheListCap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("report findings cap", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()

	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{
		"name": "oldest-critical-finding", "severity": "critical", "summary": "oldest critical",
	}, 0, "confirmed", "test", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
SELECT $1, 'finding',
       json_build_object('name', 'low-' || g, 'severity', 'low', 'summary', 'low finding'),
       0, 'confirmed', 'test'
FROM generate_series(1, 1000) AS g`, task.ExpID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "- Confirmed findings: **1001**") {
		t.Fatalf("summary missing complete total:\n%s", body)
	}
	if !strings.Contains(body, "oldest-critical-finding") {
		t.Fatalf("oldest critical finding dropped:\n%s", body)
	}
	if !strings.Contains(body, "[CRITICAL]") {
		t.Fatalf("critical severity missing:\n%s", body)
	}
}
