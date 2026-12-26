package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A transaction can take a lower activity ID and commit after higher ones. A
// client that already received those must get it when it reconnects, however
// long the commit took and however many steps came in between.
func TestStreamActivityReconnectSendsLateLowerID(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("sse reconnect", "goal", nil, 0, 0)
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
		r2.Header.Set("Last-Event-ID", r.Header.Get("Last-Event-ID"))
		h.ServeHTTP(w, r2)
	}))
	defer srv.Close()

	// read returns the steps sent up to the one with ID last, and its cursor.
	read := func(query, lastEventID string, last int64) (seqs []int64, cursor string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/activity/stream?task="+task.ID+query, nil)
		req.Header.Set("Last-Event-ID", lastEventID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "id: "); ok {
				cursor = v
			}
			if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var a ActivityDTO
				if err := json.Unmarshal([]byte(v), &a); err != nil {
					t.Fatal(err)
				}
				seqs = append(seqs, a.Seq)
				if a.Seq == last {
					return seqs, cursor
				}
			}
		}
		t.Fatalf("stream ended before step %d: %v", last, sc.Err())
		return nil, ""
	}

	const insert = `INSERT INTO activity(exploration_id, worker, kind, summary, created_at)
SELECT $1,'w','text',$2,now()-make_interval(secs=>$3) FROM generate_series(1,$4) RETURNING id`
	var late, last, next int64
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Created an hour before the steps that overtake it.
	if err := tx.QueryRow(insert, task.ExpID, "late", 3600, 1).Scan(&late); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(insert, task.ExpID, "newer", 0, 1200); err != nil {
		t.Fatal(err)
	}
	if last, err = task.Store.ActivityMaxID(); err != nil {
		t.Fatal(err)
	}
	if late >= last {
		t.Fatalf("late ID %d is not below %d", late, last)
	}
	snapshot, err := task.Store.ActivityCursor()
	if err != nil {
		t.Fatal(err)
	}
	seqs, cursor := read("", "", last)
	if slices.Contains(seqs, late) {
		t.Fatal("sent a step that was not committed")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(insert, task.ExpID, "next", 0, 1).Scan(&next); err != nil {
		t.Fatal(err)
	}

	want := []int64{late, next}
	if seqs, _ := read("", cursor, next); !slices.Equal(seqs, want) {
		t.Errorf("reconnect sent %v, want %v", seqs, want)
	}
	if seqs, _ := read("&since="+strconv.FormatInt(snapshot, 10), "", next); !slices.Equal(seqs, want) {
		t.Errorf("first connection sent %v, want %v", seqs, want)
	}
	// Deleting an intent removes its steps, and the cursor can be one of them.
	if _, err := m.pg.Exec(`DELETE FROM activity WHERE id=$1`, last); err != nil {
		t.Fatal(err)
	}
	if seqs, _ := read("", cursor, next); !slices.Equal(seqs, want) {
		t.Errorf("reconnect after a delete sent %v, want %v", seqs, want)
	}
}
