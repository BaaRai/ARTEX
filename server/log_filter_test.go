package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseLogFilters(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		want    logFilter
		wantErr bool
	}{
		{raw: "", want: logFilter{}},
		{raw: "level=ERROR&tag=pg&task=12", want: logFilter{level: "error", tag: "pg", task: "12"}},
		{raw: "level=warn", want: logFilter{level: "warn"}},
		{raw: "level=debug", wantErr: true},
		{raw: "tag=" + strings.Repeat("a", 65), wantErr: true},
		{raw: "tag=has%20space", want: logFilter{tag: "has space"}},
		{raw: "tag=activity/history", want: logFilter{tag: "activity/history"}},
		{raw: "tag=work%20work%231%20%C2%B7%20%2312", want: logFilter{tag: "work work#1 · #12"}},
		{raw: "tag=has%3Chtml", wantErr: true},
		{raw: "tag=planner-1.ok", want: logFilter{tag: "planner-1.ok"}},
		{raw: "task=abc", wantErr: true},
		{raw: "task=-1", wantErr: true},
		{raw: "unknown=1", want: logFilter{}},
	} {
		q, _ := url.ParseQuery(tc.raw)
		got, err := parseLogFilters(q)
		if (err != nil) != tc.wantErr {
			t.Fatalf("parseLogFilters(%q) err = %v, wantErr %v", tc.raw, err, tc.wantErr)
		}
		if err == nil && got != tc.want {
			t.Fatalf("parseLogFilters(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
}

func TestLogFilterMatches(t *testing.T) {
	line := LogLine{Level: "error", Tag: "PG", TaskID: "7"}
	for _, tc := range []struct {
		name   string
		filter logFilter
		line   LogLine
		want   bool
	}{
		{"empty matches all", logFilter{}, line, true},
		{"level floor exact", logFilter{level: "error"}, line, true},
		{"level floor above", logFilter{level: "error"}, LogLine{Level: "warn"}, false},
		{"level floor includes higher", logFilter{level: "warn"}, line, true},
		{"tag case-insensitive", logFilter{tag: "pg"}, line, true},
		{"tag mismatch", logFilter{tag: "planner"}, line, false},
		{"task match", logFilter{task: "7"}, line, true},
		{"task mismatch", logFilter{task: "8"}, line, false},
		{"all combined", logFilter{level: "error", tag: "pg", task: "7"}, line, true},
		{"one fails", logFilter{level: "error", tag: "pg", task: "8"}, line, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.filter.matches(tc.line); got != tc.want {
				t.Fatalf("matches(%+v) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}

// filterFixtureSink is a small ring holding one line per level/tag/task.
func filterFixtureSink() *logSinkT {
	s := &logSinkT{cap: 16, subs: map[chan struct{}]struct{}{}, out: io.Discard}
	for i, l := range []LogLine{
		{Level: "info", Tag: "pg", TaskID: "1", Text: "info pg t1"},
		{Level: "error", Tag: "planner", TaskID: "2", Text: "error planner t2"},
		{Level: "warn", Tag: "pg", TaskID: "1", Text: "warn pg t1"},
		{Level: "error", Tag: "pg", TaskID: "1", Text: "error pg t1"},
		{Level: "info", Tag: "other", Text: "info other"},
	} {
		s.add(l)
		_ = i
	}
	return s
}

// A filtered read must never skip a matching line when the caller resumes from
// the returned cursor: the cursor points at the first unexamined line, not at
// the last match and not past unread matches.
func TestLogSinkRecentFilteredCursor(t *testing.T) {
	s := filterFixtureSink()
	last := s.seq
	base := last - 4 // the first fixture line's seq (the sink reserves the restore window)

	// level=warn floor matches the 2nd, 3rd and 4th lines. The first page is capped at two.
	f := logFilter{level: "warn"}
	first, cursor := s.recentFiltered(0, 2, f)
	if len(first) != 2 || first[0].Seq != base+1 || first[1].Seq != base+2 {
		t.Fatalf("first page = %+v", first)
	}
	if cursor != base+2 {
		t.Fatalf("cursor = %d, want %d (the last examined line)", cursor, base+2)
	}
	second, cursor2 := s.recentFiltered(cursor, 2, f)
	if len(second) != 1 || second[0].Seq != base+3 {
		t.Fatalf("second page = %+v", second)
	}
	if cursor2 != last {
		t.Fatalf("final cursor = %d, want %d", cursor2, last)
	}
	// Empty result: the filter matches nothing but the cursor still advances.
	none, cursor3 := s.recentFiltered(0, 0, logFilter{tag: "missing"})
	if len(none) != 0 || cursor3 != last {
		t.Fatalf("empty filter = (%v, %d), want no lines and cursor %d", none, cursor3, last)
	}
	// No filter with no limit returns the whole ring.
	all, _ := s.recentFiltered(0, 0, logFilter{})
	if len(all) != 5 {
		t.Fatalf("unfiltered = %d lines, want 5", len(all))
	}
}

// syncRecorder is a ResponseWriter safe to read while the stream handler
// writes, with a channel closed on the first flush (the end of the replay).
type syncRecorder struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	header  http.Header
	code    int
	flushed chan struct{}
	once    sync.Once
}

func newSyncRecorder() *syncRecorder {
	return &syncRecorder{header: http.Header{}, flushed: make(chan struct{})}
}

func (r *syncRecorder) Header() http.Header { return r.header }
func (r *syncRecorder) WriteHeader(code int) {
	r.mu.Lock()
	r.code = code
	r.mu.Unlock()
}
func (r *syncRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}
func (r *syncRecorder) Flush() { r.once.Do(func() { close(r.flushed) }) }
func (r *syncRecorder) body() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

// sseLogLines parses the data frames of an SSE log body.
func sseLogLines(body string) []LogLine {
	var out []LogLine
	for _, block := range strings.Split(body, "\n\n") {
		for _, ln := range strings.Split(block, "\n") {
			if !strings.HasPrefix(ln, "data: ") {
				continue
			}
			var l LogLine
			if json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &l) == nil {
				out = append(out, l)
			}
		}
	}
	return out
}

func waitLogBody(t *testing.T, rec *syncRecorder, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.body(), want) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in %q", want, rec.body())
}

// The stream applies the filter to the replayed ring and to live lines, keeps
// the resume cursor progressing over filtered-out lines, and a reconnect with
// Last-Event-ID neither duplicates nor misses a line.
func TestStreamLogsFilteredReplayLiveAndReconnect(t *testing.T) {
	prev := logSink
	sink := filterFixtureSink()
	logSink = sink
	t.Cleanup(func() { logSink = prev })

	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	stream := func(target string, lastEventID string) (*syncRecorder, context.CancelFunc, chan struct{}) {
		rec := newSyncRecorder()
		ctx, cancel := context.WithCancel(context.Background())
		req := requestWithToken("GET", target, tok).WithContext(ctx)
		if lastEventID != "" {
			req.Header.Set("Last-Event-ID", lastEventID)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.requireAuth(http.HandlerFunc(s.streamLogs)).ServeHTTP(rec, req)
		}()
		<-rec.flushed // the replay was flushed; live lines follow
		return rec, cancel, done
	}
	stop := func(cancel context.CancelFunc, done chan struct{}) {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("log stream did not stop")
		}
	}

	// Replay: only the error lines match (level floor=error). send flushes per
	// line, so wait for the last replayed line before adding live ones.
	rec, cancel, done := stream("/api/logs/stream?level=error", "")
	waitLogBody(t, rec, "error pg t1")
	got := sseLogLines(rec.body())
	if len(got) != 2 || got[0].Text != "error planner t2" || got[1].Text != "error pg t1" {
		stop(cancel, done)
		t.Fatalf("replay = %+v", got)
	}
	// Live: a match is delivered, a filtered line is not, and the cursor still
	// advances over it.
	sink.add(LogLine{Level: "error", Tag: "pg", TaskID: "1", Text: "live error"})
	waitLogBody(t, rec, "live error")
	sink.add(LogLine{Level: "info", Tag: "pg", TaskID: "1", Text: "live info"})
	sink.add(LogLine{Level: "warn", Tag: "pg", TaskID: "1", Text: "live warn"})
	stop(cancel, done)
	got = sseLogLines(rec.body())
	if len(got) != 3 || got[2].Text != "live error" {
		t.Fatalf("after live delivery = %+v", got)
	}
	lastID := fmt.Sprint(got[len(got)-1].Seq)

	// Reconnect from the last delivered id: no duplicate replay, and a new
	// matching line is still delivered.
	rec, cancel, done = stream("/api/logs/stream?level=error", lastID)
	if replay := sseLogLines(rec.body()); len(replay) != 0 {
		stop(cancel, done)
		t.Fatalf("reconnect replayed old lines: %+v", replay)
	}
	sink.add(LogLine{Level: "error", Tag: "pg", TaskID: "1", Text: "after reconnect"})
	waitLogBody(t, rec, "after reconnect")
	stop(cancel, done)
	if got := sseLogLines(rec.body()); len(got) != 1 || got[0].Text != "after reconnect" {
		t.Fatalf("reconnect delivery = %+v", got)
	}
}

// A filter that matches nothing delivers no data frames (and the stream still
// starts and stops cleanly).
func TestStreamLogsFilteredEmpty(t *testing.T) {
	prev := logSink
	sink := filterFixtureSink()
	logSink = sink
	t.Cleanup(func() { logSink = prev })

	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	w := &flushNotify{ResponseWriter: httptest.NewRecorder(), notify: func() {}}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	s.requireAuth(http.HandlerFunc(s.streamLogs)).ServeHTTP(w, requestWithToken("GET", "/api/logs/stream?tag=matches-nothing", tok).WithContext(ctx))
	if lines := sseLogLines(w.ResponseWriter.(*httptest.ResponseRecorder).Body.String()); len(lines) != 0 {
		t.Fatalf("empty filter delivered %+v", lines)
	}
}

// An invalid filter is a 400, not a silently unfiltered stream.
func TestStreamLogsRejectsInvalidFilter(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
	tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.requireAuth(http.HandlerFunc(s.streamLogs)).ServeHTTP(w, requestWithToken("GET", "/api/logs/stream?level=debug", tok))
	if w.Code != 400 {
		t.Fatalf("status %d, want 400 (%s)", w.Code, w.Body.String())
	}
}

// The persisted history endpoint applies level/tag in SQL and the task id from
// the line text, and keeps has_more conservative so a filtered page cannot hide
// older rows.
func TestLogsHistoryFilters(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	tag := fmt.Sprintf("audit-%d", time.Now().UnixNano())
	for _, row := range []struct{ level, text string }{
		{"info", "task 11 started"},
		{"error", "task 11 failed"},
		{"warn", "task 12 retried"},
		{"error", "task 12 aborted"},
	} {
		if _, err := pg.InsertLog(row.level, tag, row.text); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM server_logs WHERE tag=$1`, tag)
	})
	get := func(query string) (int, []LogLine, bool) {
		w := httptest.NewRecorder()
		s.getLogsHistory(w, httptest.NewRequest("GET", "/api/logs/history?limit=50&tag="+tag+"&"+query, nil))
		var resp struct {
			Items   []LogLine `json:"items"`
			HasMore bool      `json:"has_more"`
		}
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, resp.Items, resp.HasMore
	}
	if code, items, _ := get(""); code != 200 || len(items) != 4 {
		t.Fatalf("unfiltered = %d %+v", code, items)
	}
	if _, items, _ := get("level=error"); len(items) != 2 {
		t.Fatalf("level=error = %+v", items)
	}
	if _, items, _ := get("level=warn"); len(items) != 3 {
		t.Fatalf("level=warn floor = %+v", items)
	}
	if _, items, _ := get("task=12"); len(items) != 2 {
		t.Fatalf("task=12 = %+v", items)
	}
	if _, items, _ := get("task=12&level=error"); len(items) != 1 || items[0].Text != "task 12 aborted" {
		t.Fatalf("task=12&level=error = %+v", items)
	}
	if _, items, _ := get("task=99"); len(items) != 0 {
		t.Fatalf("task=99 = %+v", items)
	}
	if code, _, _ := get("level=nope"); code != 400 {
		t.Fatalf("invalid filter = %d, want 400", code)
	}
}
