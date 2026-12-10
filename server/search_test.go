package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func newTestSearchServer(t *testing.T) (*Server, string) {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := signJWTVersion(key, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{
		dir: t.TempDir(),
		tasks: map[string]*Task{
			"1": {ID: "1", Name: "Billing Audit", Description: "Check checkout flow", Status: "done"},
			"2": {ID: "2", Name: "Billing API", Description: "IDOR checks", Status: "running"},
			"3": {ID: "3", Name: "Auth Hardening", Description: "Session rotation", Status: "done"},
		},
	}
	s := &Server{
		m:      m,
		engine: &Engine{},
		jwtKey: key,
	}
	return s, tok
}

func TestGlobalSearchRequiresAuth(t *testing.T) {
	s, tok := newTestSearchServer(t)
	h := s.Handler()

	// Unauthenticated request must be rejected with 401.
	req := httptest.NewRequest(http.MethodGet, "/api/search?q=billing", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/search = %d, want 401", rec.Code)
	}

	// Authenticated request with valid session cookie must succeed.
	req = httptest.NewRequest(http.MethodGet, "/api/search?q=billing", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated GET /api/search = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}

	var body struct {
		Query string          `json:"query"`
		Tasks []taskSearchHit `json:"tasks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Tasks) != 2 {
		t.Fatalf("expected 2 billing tasks, got %+v", body.Tasks)
	}
	// Running task ranks ahead of done task on equal prefix score, or higher prefix score wins.
	if body.Tasks[0].ID != "2" {
		t.Fatalf("expected Billing API (running/shorter) first, got %+v", body.Tasks)
	}
}

func TestGlobalSearchRejectsLongQuery(t *testing.T) {
	s, tok := newTestSearchServer(t)
	h := s.Handler()

	longQ := strings.Repeat("a", maxSearchQueryBytes+1)
	req := httptest.NewRequest(http.MethodGet, "/api/search?q="+longQ, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized q status = %d, want 400", rec.Code)
	}
}

func TestGlobalSearchRateLimit(t *testing.T) {
	s, tok := newTestSearchServer(t)
	now := time.Unix(1_700_000_000, 0)
	s.searchLimit = searchLimiter{
		now:    func() time.Time { return now },
		limit:  3,
		window: 10 * time.Second,
	}
	h := s.Handler()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/search?q=auth", nil)
		req.RemoteAddr = "192.0.2.10:12345"
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d = %d, want 200", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=auth", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}

	// Advancing past the window restores access.
	now = now.Add(11 * time.Second)
	req = httptest.NewRequest(http.MethodGet, "/api/search?q=auth", nil)
	req.RemoteAddr = "192.0.2.10:12345"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("post-window request = %d, want 200", rec.Code)
	}
}

func TestGlobalSearchSurfacesWorkerErrors(t *testing.T) {
	s, tok := newTestSearchServer(t)
	s.searchWorkersFn = func(context.Context, string, int) ([]db.WorkerSearchHit, error) {
		return nil, errors.New("pg down")
	}
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/search?q=billing", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var body struct {
		Tasks        []taskSearchHit      `json:"tasks"`
		Workers      []db.WorkerSearchHit `json:"workers"`
		WorkersError bool                 `json:"workers_error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !body.WorkersError {
		t.Fatalf("expected workers_error=true when SearchWorkers fails, got %+v", body)
	}
	if len(body.Tasks) != 2 {
		t.Fatalf("expected tasks still returned when workers fail, got %+v", body.Tasks)
	}
}

func TestGlobalSearchConcurrentRenameNoRace(t *testing.T) {
	s, tok := newTestSearchServer(t)
	s.searchLimit = searchLimiter{limit: 10000, window: time.Minute}
	h := s.Handler()
	task := s.m.tasks["1"]

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			name := fmt.Sprintf("Billing Audit %d", i)
			task.updateLifecycle(func(st *taskLifecycleState) {
				st.Name = name
			})
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/search?q=billing", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent search status = %d, want 200", rec.Code)
				return
			}
		}
	}()

	wg.Wait()
}

func TestGlobalSearchConcurrentRetargetNoRace(t *testing.T) {
	s, tok := newTestSearchServer(t)
	s.searchLimit = searchLimiter{limit: 10000, window: time.Minute}
	h := s.Handler()
	task := s.m.tasks["1"]

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			goal := fmt.Sprintf("Audit https://retargeted-%d.example.com/billing", i)
			s.m.mu.Lock()
			task.Goal = goal
			s.m.mu.Unlock()
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			req := httptest.NewRequest(http.MethodGet, "/api/search?q=billing", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent search status = %d, want 200", rec.Code)
				return
			}
		}
	}()

	wg.Wait()
}
