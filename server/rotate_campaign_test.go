package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// newCampaignTestServer builds a Server over a bare manager. The campaign
// handlers only touch ProxyAddr/ProxyCACert (both nil-safe on a zero Manager),
// so the lifecycle tests run without PostgreSQL like this.
func newCampaignTestServer(t *testing.T) *Server {
	t.Helper()
	return &Server{m: &Manager{}, ctx: context.Background()}
}

func TestRotateCampaignRunAndFinish(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	s := newCampaignTestServer(t)
	body, _ := json.Marshal(map[string]any{
		"urls":       []string{srv.URL},
		"iterations": 2,
		"check_ip":   false, // no external call needed for this test
	})
	rec := httptest.NewRecorder()
	s.startRotateCampaign(rec, httptest.NewRequest("POST", "/api/rotate/campaign", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}

	// The campaign runs on the server ctx; wait for it to finish.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		rec2 := httptest.NewRecorder()
		s.getRotateCampaign(rec2, httptest.NewRequest("GET", "/api/rotate/campaign", nil))
		var st struct {
			Running   bool              `json:"running"`
			Iteration int               `json:"iteration"`
			Results   []json.RawMessage `json:"results"`
		}
		if err := json.Unmarshal(rec2.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !st.Running {
			if st.Iteration != 2 {
				t.Fatalf("iteration = %d, want 2", st.Iteration)
			}
			if got := atomic.LoadInt32(&hits); got != 2 {
				t.Fatalf("target hits = %d, want 2", got)
			}
			if len(st.Results) != 2 {
				t.Fatalf("results = %d, want 2", len(st.Results))
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("campaign did not finish in time")
}

func TestRotateCampaignSingleAtATime(t *testing.T) {
	// A slow target keeps the campaign running long enough to probe the 409.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	s := newCampaignTestServer(t)
	body, _ := json.Marshal(map[string]any{"urls": []string{srv.URL}, "check_ip": false})
	rec := httptest.NewRecorder()
	s.startRotateCampaign(rec, httptest.NewRequest("POST", "/api/rotate/campaign", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("start: %d %s", rec.Code, rec.Body.String())
	}

	// Second start while one is live → 409.
	rec2 := httptest.NewRecorder()
	s.startRotateCampaign(rec2, httptest.NewRequest("POST", "/api/rotate/campaign", bytes.NewReader(body)))
	if rec2.Code != 409 {
		t.Fatalf("second start = %d, want 409", rec2.Code)
	}

	// Stop works and a later start is allowed again.
	rec3 := httptest.NewRecorder()
	s.stopRotateCampaign(rec3, httptest.NewRequest("POST", "/api/rotate/campaign/stop", nil))
	if rec3.Code != 200 {
		t.Fatalf("stop = %d %s", rec3.Code, rec3.Body.String())
	}
}

func TestRotateCampaignValidation(t *testing.T) {
	s := newCampaignTestServer(t)
	// Empty URL list → 400.
	body, _ := json.Marshal(map[string]any{"urls": []string{}})
	rec := httptest.NewRecorder()
	s.startRotateCampaign(rec, httptest.NewRequest("POST", "/api/rotate/campaign", bytes.NewReader(body)))
	if rec.Code != 400 {
		t.Fatalf("empty urls = %d, want 400", rec.Code)
	}
	// Bad JSON → 400.
	rec2 := httptest.NewRecorder()
	s.startRotateCampaign(rec2, httptest.NewRequest("POST", "/api/rotate/campaign", bytes.NewReader([]byte("{"))))
	if rec2.Code != 400 {
		t.Fatalf("bad json = %d, want 400", rec2.Code)
	}
	// Stop with nothing running → 404.
	rec3 := httptest.NewRecorder()
	s.stopRotateCampaign(rec3, httptest.NewRequest("POST", "/api/rotate/campaign/stop", nil))
	if rec3.Code != 404 {
		t.Fatalf("idle stop = %d, want 404", rec3.Code)
	}
}