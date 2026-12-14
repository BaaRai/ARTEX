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

// T4 (onda 5.3) route pins: GET absence = {} + 200, unknown task = 404 both
// verbs, PUT replaces (omitted lists clear), bad kind / bad JSON / bad id = 400,
// round trip mirrors every field. Harness mirrors testCanaryServer: real PG +
// direct handler calls (no JWT/mux needed for these two verbs).

func assessmentRouteServer(t *testing.T) (*db.DB, int64, *Server) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// UpsertTaskAssessment seals known_creds; without an initialized box it
	// would fail with errNoSecretKey.
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	task, err := pg.CreateTaskWithOptions(fmt.Sprintf("t-assess-%d", time.Now().UnixMilli()), "assessment fixture", db.TaskCreateOptions{})
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	idStr := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_ = pg.DeleteTask(task.ID) // cascades the assessment row away
		_ = pg.Close()
	})
	s := &Server{
		m:      &Manager{pg: pg, tasks: map[string]*Task{idStr: {ID: idStr}}},
		engine: NewEngine(nil),
		ctx:    context.Background(),
	}
	return pg, task.ID, s
}

func assessReq(s *Server, method, id, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/tasks/"+id+"/assessment", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	if method == http.MethodPut {
		s.taskAssessmentPut(w, r)
	} else {
		s.taskAssessmentGet(w, r)
	}
	return w
}

const assessmentWireJSON = `{"risk_areas":"payments","avoid_lists":[{"kind":"window","value":"Fri 02:00-04:00","note":"batch"}],"known_creds":[{"role":"admin","username":"svc_admin","note":"tok_live_x"}],"prior_findings":[{"id":"F-12","severity":"high","note":"IDOR"}],"api_specs":[{"name":"orders-openapi","location":"docs/specs/orders.yaml"}],"specs_notes":"see repo"}`

func TestTaskAssessmentRoutes(t *testing.T) {
	_, id, s := assessmentRouteServer(t)
	idStr := strconv.FormatInt(id, 10)

	// GET before any assessment: absence is data — 200 with {}.
	w := assessReq(s, "GET", idStr, "")
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "{}" {
		t.Fatalf("missing assessment: code=%d body=%q", w.Code, w.Body.String())
	}

	// PUT stores, echoes the same shape.
	w = assessReq(s, "PUT", idStr, assessmentWireJSON)
	if w.Code != 200 {
		t.Fatalf("put: code=%d body=%s", w.Code, w.Body.String())
	}

	// GET mirrors every field.
	w = assessReq(s, "GET", idStr, "")
	if w.Code != 200 {
		t.Fatalf("get after put: %d", w.Code)
	}
	var back db.Assessment
	if err := json.Unmarshal(w.Body.Bytes(), &back); err != nil {
		t.Fatalf("get body not Assessment JSON: %v (%s)", err, w.Body.String())
	}
	var want db.Assessment
	if err := json.Unmarshal([]byte(assessmentWireJSON), &want); err != nil {
		t.Fatal(err)
	}
	if back.RiskAreas != want.RiskAreas || len(back.AvoidLists) != 1 || back.AvoidLists[0] != want.AvoidLists[0] ||
		len(back.KnownCreds) != 1 || back.KnownCreds[0] != want.KnownCreds[0] ||
		len(back.PriorFindings) != 1 || back.PriorFindings[0] != want.PriorFindings[0] ||
		len(back.APISpecs) != 1 || back.APISpecs[0] != want.APISpecs[0] || back.SpecsNotes != want.SpecsNotes {
		t.Fatalf("mirror mismatch:\n got=%+v\nwant=%+v", back, want)
	}

	// Unknown task: 404 on both verbs (distinct from "no assessment yet").
	if w := assessReq(s, "GET", "999999999", ""); w.Code != 404 {
		t.Fatalf("unknown task GET: %d", w.Code)
	}
	if w := assessReq(s, "PUT", "999999999", assessmentWireJSON); w.Code != 404 {
		t.Fatalf("unknown task PUT: %d", w.Code)
	}

	// Bad avoid kind: 400 (and nothing stored over the previous good row? the
	// upsert refuses before writing, so GET still mirrors).
	if w := assessReq(s, "PUT", idStr, `{"avoid_lists":[{"kind":"banana","value":"x"}]}`); w.Code != 400 {
		t.Fatalf("bad kind: %d body=%s", w.Code, w.Body.String())
	}

	// Broken JSON: 400. Empty body: 200 (clears everything).
	if w := assessReq(s, "PUT", idStr, `{oops`); w.Code != 400 {
		t.Fatalf("bad json: %d", w.Code)
	}

	// Invalid id: 400.
	if w := assessReq(s, "GET", "abc", ""); w.Code != 400 {
		t.Fatalf("bad id: %d", w.Code)
	}

	// Replace semantics: omitted lists clear (never merge).
	if w := assessReq(s, "PUT", idStr, `{"risk_areas":"only risk"}`); w.Code != 200 {
		t.Fatalf("replace put: %d", w.Code)
	}
	w = assessReq(s, "GET", idStr, "")
	if w.Code != 200 {
		t.Fatalf("get after replace: %d", w.Code)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.RiskAreas != "only risk" || len(back.AvoidLists) != 0 || len(back.KnownCreds) != 0 ||
		len(back.PriorFindings) != 0 || len(back.APISpecs) != 0 || back.SpecsNotes != "" {
		t.Fatalf("replace did not clear: %+v", back)
	}
}

func TestTaskAssessmentBriefEndpoint(t *testing.T) {
	// The wire shape must render the pinned Brief() header when full — guards
	// that the stored JSON actually feeds the F9 renderer (T5 consumes this).
	_, id, s := assessmentRouteServer(t)
	idStr := strconv.FormatInt(id, 10)
	if w := assessReq(s, "PUT", idStr, assessmentWireJSON); w.Code != 200 {
		t.Fatal(w.Code)
	}
	a, found, err := s.m.PG().GetTaskAssessment(context.Background(), id)
	if err != nil || !found || a == nil {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	brief := a.Brief()
	if !strings.HasPrefix(brief, "## ASSESSMENT GUIDANCE (operator-provided; constraints are binding)\n") {
		t.Fatalf("brief header missing:\n%s", brief)
	}
	for _, frag := range []string{"### Risk areas\npayments", "- [window] Fri 02:00-04:00 — batch", "- admin / svc_admin", "- F-12 (high): IDOR", "- orders-openapi: docs/specs/orders.yaml", "### Notes\nsee repo"} {
		if !strings.Contains(brief, frag) {
			t.Fatalf("brief missing %q:\n%s", frag, brief)
		}
	}
}
