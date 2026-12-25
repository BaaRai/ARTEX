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

// A transaction can take a lower activity ID and commit after a higher one. A
// client that already received the higher one must get it when it connects.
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
	const insert = `INSERT INTO activity(exploration_id, worker, kind, summary, created_at) VALUES($1,'w','text',$2,now()-make_interval(secs=>$3)) RETURNING id`
	var old, late, last, next int64
	if err := m.pg.QueryRow(insert, task.ExpID, "old", 3600).Scan(&old); err != nil {
		t.Fatal(err)
	}
	tx, err := m.pg.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tx.QueryRow(insert, task.ExpID, "late", 0).Scan(&late); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(insert, task.ExpID, "last", 0).Scan(&last); err != nil {
		t.Fatal(err)
	}
	if late >= last {
		t.Fatalf("late ID %d is not below %d", late, last)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(insert, task.ExpID, "next", 0).Scan(&next); err != nil {
		t.Fatal(err)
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

	// read returns the steps and cursors sent up to "next".
	read := func(query, lastEventID string) (seqs, cursors []int64) {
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
				id, _ := strconv.ParseInt(v, 10, 64)
				cursors = append(cursors, id)
			}
			if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				var a ActivityDTO
				if err := json.Unmarshal([]byte(v), &a); err != nil {
					t.Fatal(err)
				}
				seqs = append(seqs, a.Seq)
				if a.Seq == next {
					return seqs, cursors
				}
			}
		}
		t.Fatalf("stream ended before step %d: %v", next, sc.Err())
		return nil, nil
	}

	id := strconv.FormatInt(last, 10)
	check := func(label, query, lastEventID string) {
		t.Helper()
		seqs, cursors := read(query, lastEventID)
		if !slices.Contains(seqs, late) {
			t.Errorf("%s sent %v, without the late step %d", label, seqs, late)
		}
		if slices.Contains(seqs, old) {
			t.Errorf("%s sent %v, with step %d from an hour ago", label, seqs, old)
		}
		if !slices.IsSorted(cursors) || cursors[0] < last {
			t.Errorf("%s: cursors %v go below %d", label, cursors, last)
		}
	}
	check("reconnect", "", id)
	check("first connection", "&since="+id, "")
	// Deleting an intent removes its steps, and the cursor can be one of them.
	if _, err := m.pg.Exec(`DELETE FROM activity WHERE id=$1`, last); err != nil {
		t.Fatal(err)
	}
	check("reconnect after a delete", "", id)
}
