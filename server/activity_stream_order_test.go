package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Every stored activity must reach an open activity stream, also when several
// workers of one task emit at the same time.
func TestStreamActivityConcurrentEmitters(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("sse order", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := strconv.ParseInt(task.ID, 10, 64); err == nil {
		t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: context.Background(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	h := s.requireAuth(http.HandlerFunc(s.streamActivity))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := requestWithToken("GET", r.URL.String(), tok).WithContext(r.Context())
		h.ServeHTTP(w, r2)
	}))
	defer srv.Close()

	for round := 0; round < 2; round++ {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		last, _, err := task.Store.ActivityList(nil, 0, 100000)
		if err != nil {
			t.Fatal(err)
		}
		var since int64
		if n := len(last); n > 0 {
			since = last[n-1].ID
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/activity/stream?task="+task.ID+"&since="+strconv.FormatInt(since, 10), nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		if !sc.Scan() { // ": ok"
			t.Fatal("stream did not open")
		}
		got := map[int64]bool{}
		resume := since
		wentBack := false
		var mu sync.Mutex
		done := make(chan struct{})
		go func() {
			defer close(done)
			for sc.Scan() {
				if v, ok := strings.CutPrefix(sc.Text(), "id: "); ok {
					id, _ := strconv.ParseInt(v, 10, 64)
					mu.Lock()
					wentBack = wentBack || id < resume
					resume = id
					mu.Unlock()
				}
				if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
					var a ActivityDTO
					_ = json.Unmarshal([]byte(v), &a)
					mu.Lock()
					got[a.Seq] = true
					mu.Unlock()
				}
			}
		}()
		time.Sleep(200 * time.Millisecond) // let the (empty) replay finish
		if since > 0 {
			// A live broadcast for the cursor step the client already holds must be skipped.
			s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: since, Worker: "w", Kind: "text", Summary: "cursor"})
		}
		// An activity that committed after a higher ID was read from history.
		s.engine.Broadcaster().Publish(task.ID, db.Activity{ID: since - 1, Worker: "w", Kind: "text", Summary: "late"})
		// A notice that could not be stored has no ID.
		s.engine.Broadcaster().Publish(task.ID, db.Activity{Worker: "w", Kind: "text", Summary: "notice", IsError: true})
		var wg sync.WaitGroup
		var stored []int64
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 25; i++ { // 200 in total, below the 256 subscriber buffer
					s.engine.emitActivity(task, db.Activity{Worker: "w", Kind: "text", Summary: "x"})
				}
			}()
		}
		wg.Wait()
		time.Sleep(2 * time.Second)
		items, _, err := task.Store.ActivityList(nil, since, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range items {
			stored = append(stored, a.ID)
		}
		cancel()
		<-done
		resp.Body.Close()
		if wentBack {
			t.Fatalf("round %d: the resume cursor went back", round)
		}
		if since > 0 && got[since] {
			t.Fatalf("round %d: the cursor activity %d was re-sent", round, since)
		}
		if !got[since-1] {
			t.Fatalf("round %d: the late activity below the replay cursor was dropped", round)
		}
		missing := 0
		for _, id := range stored {
			if !got[id] {
				missing++
			}
		}
		if missing > 0 {
			t.Fatalf("round %d: stream delivered %d of %d stored activities (%d lost)", round, len(stored)-missing, len(stored), missing)
		}
	}
}
