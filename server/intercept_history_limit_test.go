package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// TestInterceptHistoryLimitAlias: ?limit=N behaves like ?size=N on both
// history endpoints (same paging vocabulary as /api/intercept/decisions);
// an explicit ?size wins over ?limit.
func TestInterceptHistoryLimitAlias(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m, jwtKey: []byte("approval-limit-alias-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	scope := "approval-http-limit-alias"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id IN ($1,$2)`, scope, scope+"-other") })
	for i := 0; i < 3; i++ {
		if _, err := d.CreateDecidedIntercept(0, 0, scope, "test", "Bash", []byte(`{}`), "allowed", "[fixture] limit-alias"); err != nil {
			t.Fatal(err)
		}
	}
	do := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	var b struct {
		Items    []db.InterceptApprovalRow `json:"items"`
		Page     int                       `json:"page"`
		PageSize int                       `json:"page_size"`
	}
	if rec := do("/api/intercept/history?limit=1"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &b) != nil {
		t.Fatalf("limit=1: %d %s", rec.Code, rec.Body.String())
	}
	if b.PageSize != 1 || len(b.Items) != 1 {
		t.Fatalf("limit=1: page_size=%d items=%d want 1/1", b.PageSize, len(b.Items))
	}
	if rec := do("/api/intercept/history?size=2&limit=1"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &b) != nil {
		t.Fatalf("size+limit: %d %s", rec.Code, rec.Body.String())
	}
	if b.PageSize != 2 {
		t.Fatalf("explicit size must win over limit: page_size=%d want 2", b.PageSize)
	}
	if rec := do("/api/intercept/task/" + scope + "?limit=2"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &b) != nil {
		t.Fatalf("task limit=2: %d %s", rec.Code, rec.Body.String())
	}
	if b.PageSize != 2 || len(b.Items) != 2 {
		t.Fatalf("task limit=2: page_size=%d items=%d want 2/2", b.PageSize, len(b.Items))
	}
}
