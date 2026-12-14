package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// testCanaryServer returns a Server over real PG with one live task, so the
// canary route exercises the production code path (Manager.PG plus
// reloadTamperHooks).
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
		_, _ = pg.Exec(`DELETE FROM traffic_tamper_hooks WHERE name=$1`, db.CanaryHookName(task.ID))
		_, _ = pg.Exec(`DELETE FROM task_canaries WHERE task_id=$1`, task.ID)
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

func TestCanaryRotateRouteReturnsNewToken(t *testing.T) {
	pg, task, s := testCanaryServer(t)
	oldTok, _, err := pg.EnsureTaskCanary(context.Background(), task.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary: %v", err)
	}

	idStr := strconv.FormatInt(task.ID, 10)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+idStr+"/canary/rotate", strings.NewReader(""))
	rec := httptest.NewRecorder()
	s.rotateTaskCanary(rec, req.WithContext(context.Background()))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want 200", rec.Code, rec.Body.String())
	}
	var out struct {
		TaskID string `json:"task_id"`
		Token  string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("response json: %v (%s)", err, rec.Body.String())
	}
	if out.TaskID != idStr {
		t.Fatalf("task_id = %q, want %q", out.TaskID, idStr)
	}
	if out.Token == "" || out.Token == oldTok || !strings.HasPrefix(out.Token, "axc-") {
		t.Fatalf("token = %q (old %q), want a fresh axc- token", out.Token, oldTok)
	}
	stored, ok, err := pg.TaskCanaryToken(context.Background(), task.ID)
	if err != nil || !ok || stored != out.Token {
		t.Fatalf("stored token = (%q, %v, %v), want (%q)", stored, ok, err, out.Token)
	}
}

// A terminal task stops planting its token on the shared proxy; the token row
// stays, so a resumed task's next bundle build re-plants the same token.
func TestTerminalStatusDropsCanaryHook(t *testing.T) {
	ctx := context.Background()
	pg, task, s := testCanaryServer(t)
	tok, _, err := pg.EnsureTaskCanary(ctx, task.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary: %v", err)
	}
	if err := s.m.SetTaskStatus(strconv.FormatInt(task.ID, 10), "done"); err != nil {
		t.Fatalf("SetTaskStatus: %v", err)
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM traffic_tamper_hooks WHERE name=$1`, db.CanaryHookName(task.ID)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("terminal task kept %d canary hook rows (err %v)", n, err)
	}
	again, _, err := pg.EnsureTaskCanary(ctx, task.ID)
	if err != nil || again != tok {
		t.Fatalf("re-plant = (%q, %v), want the same token %q", again, err, tok)
	}
	var enabled bool
	if err := pg.QueryRow(`SELECT enabled FROM traffic_tamper_hooks WHERE name=$1`, db.CanaryHookName(task.ID)).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("re-planted hook enabled=%v err=%v; want enabled", enabled, err)
	}
}

func TestCanaryRotateRouteErrors(t *testing.T) {
	_, task, s := testCanaryServer(t)
	cases := []struct {
		name string
		id   string
		want int
	}{
		{"bad id", "notanumber", http.StatusBadRequest},
		{"unknown task", "999999999", http.StatusNotFound},
		{"no canary planted", strconv.FormatInt(task.ID, 10), http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+tc.id+"/canary/rotate", strings.NewReader(""))
			rec := httptest.NewRecorder()
			s.rotateTaskCanary(rec, req.WithContext(context.Background()))
			if rec.Code != tc.want {
				t.Fatalf("status = %d body=%s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}
}

// TestCanaryDTOExportsMatchedField checks the JSON export surface: the field
// is always present (false by default) so VDP intake tooling sees an explicit
// verdict instead of an omitted key.
func TestCanaryDTOExportsMatchedField(t *testing.T) {
	raw, err := json.Marshal(findingFromDB(&db.DBFinding{ID: 7, CanaryMatched: true}, nil))
	if err != nil {
		t.Fatalf("marshal matched: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if v, present := m["canary_matched"]; !present || v != true {
		t.Fatalf("canary_matched = %v (present=%v), want true", v, present)
	}

	raw2, err := json.Marshal(findingFromDB(&db.DBFinding{ID: 8}, nil))
	if err != nil {
		t.Fatalf("marshal default: %v", err)
	}
	var m2 map[string]any
	if err := json.Unmarshal(raw2, &m2); err != nil {
		t.Fatalf("unmarshal default: %v", err)
	}
	if v, present := m2["canary_matched"]; !present || v != false {
		t.Fatalf("default canary_matched = %v (present=%v), want explicit false", v, present)
	}
}
