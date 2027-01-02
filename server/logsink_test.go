package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestStreamLogsCatchesUpAfterBurst(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		history   int
		burst     int
		followup  int
		revoke    bool
		emptyWake bool
		skipped   int
		want      int
	}{
		{name: "slow reader", burst: 300, want: 300},
		{name: "during capped replay", history: 1100, burst: 300, skipped: 100, want: 1300},
		{name: "during catch-up", burst: 300, followup: 400, want: 700},
		{name: "beyond initial replay limit", burst: 1200, want: 1200},
		{name: "ring wrapped", burst: 3100, skipped: 100, want: 3000},
		{name: "logout during catch-up", burst: 300, revoke: true, want: 1},
		{name: "logout on empty wake", history: 1, revoke: true, emptyWake: true, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				sink := &logSinkT{cap: 3000}
				add := func(n int) {
					for range n {
						sink.add(LogLine{Text: "entry"})
					}
				}
				add(tc.history)
				s := &Server{ctx: t.Context(), jwtKey: []byte("0123456789abcdef0123456789abcdef"), sessions: newMemSessions()}
				tok, err := s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), artexUser(t, s), 0)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				flushes := 0
				w := &flushNotify{ResponseWriter: rec, notify: func() {
					flushes++
					switch flushes {
					case 1:
						// Hold the initial flush until the entire burst has arrived.
						add(tc.burst)
					case 2:
						add(tc.followup)
						if tc.revoke && logoutStatus(s, tok) != http.StatusNoContent {
							t.Error("logout failed")
						}
						if tc.emptyWake {
							// Simulate a notification already covered by the initial snapshot.
							for ch := range sink.subs {
								ch <- struct{}{}
							}
						}
					}
				}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				req := requestWithToken("GET", "/api/logs/stream", tok).WithContext(ctx)
				h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					s.streamLogsFrom(w, r, sink)
				}))
				go h.ServeHTTP(w, req)
				synctest.Wait()
				if tc.revoke && len(sink.subs) != 0 {
					t.Error("stream still subscribed after logout")
				}
				cancel()
				synctest.Wait()

				first := int64(logRestoreLimit + tc.skipped + 1)
				frames := strings.Split(strings.TrimSpace(rec.Body.String()), "\n\n")
				if len(frames) != tc.want {
					t.Fatalf("got %d frames, want %d", len(frames), tc.want)
				}
				for i, frame := range frames {
					var line LogLine
					if err := json.Unmarshal([]byte(strings.TrimPrefix(frame, "data: ")), &line); err != nil {
						t.Fatal(err)
					}
					if line.Seq != first+int64(i) || line.Text != "entry" {
						t.Fatalf("frame %d = %+v, want sequence %d", i, line, first+int64(i))
					}
				}
			})
		})
	}
}

func TestLogSinkLiveBatchAfterWrap(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 5}
	for range 9 {
		s.add(LogLine{})
	}
	// The first batch straddles the end of the backing slice.
	lines, cursor := s.readWindow(0, 0, 2)
	if len(lines) != 2 || cap(lines) != 2 || lines[0].Seq != s.seq-4 || lines[1].Seq != s.seq-3 || cursor != s.seq {
		t.Fatalf("first batch = %+v, cap=%d, cursor=%d", lines, cap(lines), cursor)
	}
}

func TestLogSinkUnsubscribeDuringAddDoesNotPanic(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 8, out: io.Discard}
	var wg sync.WaitGroup
	for range 32 {
		_, unsub := s.subscribe()
		wg.Go(func() {
			unsub()
		})
		s.add(LogLine{Text: "line"})
	}
	wg.Wait()
	s.add(LogLine{Text: "after"})
}

func TestLogSinkRecentWindow(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 3}
	if lines, cursor := s.recent(0, 1); lines != nil || cursor != 0 {
		t.Fatalf("empty sink = (%v, %d)", lines, cursor)
	}
	for range 5 {
		s.add(LogLine{Text: "original"})
	}
	last := s.seq
	for _, tc := range []struct {
		since int64
		limit int
		want  int
	}{
		{math.MinInt64, 0, 3},
		{0, -1, 3},
		{0, 1, 1},
		{last - 3, 10, 3},
		{last - 2, 1, 1},
		{last - 2, 3, 2},
		{last, 3, 0},
		{math.MaxInt64, 3, 0},
	} {
		lines, cursor := s.recent(tc.since, tc.limit)
		if len(lines) != tc.want || cursor != last {
			t.Fatalf("recent(%d, %d) = (%v, %d), want %d lines and cursor %d", tc.since, tc.limit, lines, cursor, tc.want, last)
		}
		for i, line := range lines {
			if line.Seq != last-int64(tc.want-1-i) || line.Text != "original" {
				t.Fatalf("recent(%d, %d)[%d] = %+v", tc.since, tc.limit, i, line)
			}
			lines[i].Text = "caller mutation"
		}
	}
}

func TestLogSinkConcurrentDBQueueFollowsSequence(t *testing.T) {
	t.Parallel()
	const producers, entries = 16, 128
	s := &logSinkT{cap: 32, dbCh: make(chan LogLine, producers*entries)}
	var writers sync.WaitGroup
	for range producers {
		writers.Go(func() {
			for range entries {
				s.add(LogLine{})
			}
		})
	}
	writers.Wait()
	if len(s.dbCh) != producers*entries {
		t.Fatalf("unexpected queue size %d", len(s.dbCh))
	}
	for i := range producers * entries {
		line := <-s.dbCh
		if want := int64(logRestoreLimit + i + 1); line.Seq != want {
			t.Fatalf("queue entry %d has sequence %d, want %d", i, line.Seq, want)
		}
	}
}

func TestLogSinkStampDBIDAfterEviction(t *testing.T) {
	t.Parallel()
	s := &logSinkT{cap: 3, dbCh: make(chan LogLine, 1)}
	s.stampDBID(0, 5)
	for range 4 {
		s.add(LogLine{})
	}
	// A full DB queue does not stop the ring from advancing.
	evicted := <-s.dbCh
	s.stampDBID(evicted.Seq, 7)
	s.stampDBID(s.seq+1, 8)
	s.stampDBID(s.seq-1, 9)
	s.stampDBID(s.seq, 10)
	lines, _ := s.recent(0, 0)
	if len(lines) != 3 || lines[0].DBID != 0 || lines[1].DBID != 9 || lines[2].DBID != 10 {
		t.Fatalf("unexpected IDs after delayed writes: %+v", lines)
	}
}

func TestLogSinkWrappedWindows(t *testing.T) {
	t.Parallel()
	for _, capacity := range []int{0, 1, 7} {
		s := &logSinkT{cap: capacity}
		for i := 1; i <= 30; i++ {
			s.add(LogLine{})
			last := int64(logRestoreLimit + i)
			s.stampDBID(last, last+900)
			s.stampDBID(last-int64(capacity), -1) // retired slot, possibly reused
			for _, limit := range []int{0, 1, 3, 10} {
				for _, lag := range []int{0, 1, 4, 9} {
					lines, cursor := s.recent(last-int64(lag), limit)
					want := min(i, capacity, lag)
					if limit > 0 {
						want = min(want, limit)
					}
					if len(lines) != want || cursor != last {
						t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got count=%d cursor=%d, want %d and %d", capacity, i, lag, limit, len(lines), cursor, want, last)
					}
					for j, line := range lines {
						seq := last - int64(want-1-j)
						if line.Seq != seq || line.DBID != seq+900 {
							t.Fatalf("capacity=%d i=%d lag=%d limit=%d: got %+v, want sequence %d with its own DBID", capacity, i, lag, limit, line, seq)
						}
					}
				}
			}
		}
	}
}

func TestLogSinkConcurrentSnapshots(t *testing.T) {
	t.Parallel()
	const n = 2048
	s := &logSinkT{cap: 17, dbCh: make(chan LogLine, n)}
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 1; i <= n; i++ {
			s.add(LogLine{Text: "original"})
		}
		close(s.dbCh)
	})
	wg.Go(func() {
		for l := range s.dbCh {
			s.stampDBID(l.Seq, l.Seq+1)
		}
	})
	for range 3 {
		wg.Go(func() {
			for range n {
				lines, cursor := s.recent(0, 0)
				for i, l := range lines {
					want := cursor - int64(len(lines)-1-i)
					if l.Seq != want || (l.DBID != 0 && l.DBID != want+1) || l.Text != "original" {
						t.Errorf("inconsistent snapshot at cursor %d: %+v", cursor, l)
						return
					}
					lines[i].Text = "reader copy"
				}
			}
		})
	}
	wg.Wait()
	lines, cursor := s.recent(0, 0)
	if len(lines) != s.cap || cursor != logRestoreLimit+n {
		t.Fatalf("final count=%d cursor=%d", len(lines), cursor)
	}
	for _, line := range lines {
		if line.DBID != line.Seq+1 || line.Text != "original" {
			t.Fatalf("inconsistent final line: %+v", line)
		}
	}
}

func BenchmarkLogSinkAddFull(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.add(LogLine{Text: "log entry"})
	}
}

func BenchmarkLogSinkStampDBID(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.stampDBID(s.seq, 10)
	}
}

func BenchmarkLogSinkRecentOne(b *testing.B) {
	s := &logSinkT{cap: 3000}
	for range s.cap {
		s.add(LogLine{Text: "log entry"})
	}
	b.ReportAllocs()
	for b.Loop() {
		s.recent(0, 1)
	}
}

func openTestLogFile(t *testing.T, s *logSinkT, path string) {
	t.Helper()
	s.openLogFile(path)
	if s.file == nil {
		t.Fatal("log file not opened")
	}
	// Rotation replaces the handle. Close the final one before TempDir cleanup.
	t.Cleanup(func() { s.file.Close() })
}

// Use real filesystem renames. Both the startup handle and its replacement
// must allow rotation while open, including on Windows.
func TestLogSinkRotatesAfterRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "panel.log")
	if err := os.WriteFile(path, []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &logSinkT{out: io.Discard, fileMax: 4, fileBackups: 2}
	openTestLogFile(t, s, path)
	for _, line := range []string{"b\n", "two\n", "end\n"} {
		if _, err := s.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	for suffix, want := range map[string]string{"": "end\n", ".1": "two\n", ".2": "a\nb\n"} {
		if b, err := os.ReadFile(path + suffix); err != nil || string(b) != want {
			t.Errorf("panel.log%s = %q, %v, want %q", suffix, b, err, want)
		}
	}
}

func TestLogSinkFileMirrorRotatesAndMasks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 32, fileBackups: 2}
	openTestLogFile(t, s, path)
	for i := range 13 {
		if _, err := s.Write([]byte("line-" + string(rune('a'+i)) + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "line-m\n" {
		t.Fatalf("current log = %q, want latest line only", cur)
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Fatal("rotation kept more than configured backups")
	}
	b1, err := os.ReadFile(path + ".1")
	if err != nil || string(b1) != "line-i\nline-j\nline-k\nline-l\n" {
		t.Fatalf("backup .1 = %q, %v", b1, err)
	}
	b2, err := os.ReadFile(path + ".2")
	if err != nil || string(b2) != "line-e\nline-f\nline-g\nline-h\n" {
		t.Fatalf("backup .2 = %q, %v", b2, err)
	}
	maskedPath := filepath.Join(dir, "masked.log")
	s2 := &logSinkT{cap: 8, out: io.Discard}
	openTestLogFile(t, s2, maskedPath)
	_, _ = s2.Write([]byte("ERROR request https://user:secret@example.test/path\n"))
	b, err := os.ReadFile(maskedPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "secret") || !strings.Contains(string(b), "user:xxxxx@") {
		t.Fatalf("log file did not mask URL credentials: %q", b)
	}
}

func TestLogSinkCleanupMustFinishBeforeNextRotation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "panel.log")
	var terminal strings.Builder
	s := &logSinkT{cap: 8, out: &terminal, fileMax: 4, fileBackups: 1, dbCh: make(chan LogLine, 8)}
	openTestLogFile(t, s, path)
	fail := true
	s.removeFile = func(name string) error {
		if fail {
			return os.ErrPermission
		}
		return os.Remove(name)
	}
	check := func(name, want string) {
		t.Helper()
		if b, err := os.ReadFile(name); err != nil || string(b) != want {
			t.Errorf("got %q, %v for %s, want %q", b, err, filepath.Base(name), want)
		}
	}
	for _, line := range []string{"one\n", "two\n", "3\n", "4\n", "5\n", "6\n"} {
		_, _ = s.Write([]byte(line))
		select {
		case got := <-s.dbCh:
			if got.Text != strings.TrimSpace(line) {
				t.Fatalf("database queue got %q for %q", got.Text, line)
			}
		default:
			t.Fatalf("database queue missed %q", line)
		}
	}
	// The third write committed the rotation. Even when cleanup fails,
	// writes that fit still reach the file, and all reach the other sinks.
	check(path, "3\n4\n")
	check(path+".1", "two\n")
	staged, err := filepath.Glob(path + ".rotate-*")
	if err != nil || len(staged) != 1 {
		t.Fatalf("staged files = %v, %v", staged, err)
	}
	check(staged[0], "one\n")
	const want = "one\ntwo\n3\n4\n5\n6\n"
	if terminal.String() != want || sinkText(s) != want {
		t.Fatal("a full file interrupted terminal or live logs")
	}
	fail = false
	_, _ = s.Write([]byte("new\n"))
	check(path, "new\n")
	check(path+".1", "3\n4\n")
	if staged, err := filepath.Glob(path + ".rotate-*"); err != nil || len(staged) != 0 {
		t.Fatalf("staging not cleaned up after recovery: %v, %v", staged, err)
	}
}

func TestLogSinkOversizedLineDoesNotEvictFiles(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "panel.log")
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 1}
	openTestLogFile(t, s, path)
	for _, text := range []string{"large\n", "one\n", "two\n", "large\n"} {
		_, _ = s.Write([]byte(text))
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "two\n" {
		t.Fatalf("current = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".1"); err != nil || string(b) != "one\n" {
		t.Fatalf("backup = %q, %v", b, err)
	}
	if got := sinkText(s); got != "large\none\ntwo\nlarge\n" {
		t.Fatalf("live log = %q", got)
	}
}

func TestLogSinkRotationFailureKeepsCurrentFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".1", []byte("backup1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".2", []byte("backup2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
	s.renameFile = func(from, to string) error {
		if strings.HasSuffix(from, ".1") && strings.HasSuffix(to, ".2") {
			return errors.New("injected rename failure")
		}
		return os.Rename(from, to)
	}
	openTestLogFile(t, s, path)
	if _, err := s.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(cur) != "old\n" {
		t.Fatalf("rotation failure changed full log: %q", cur)
	}
	b1, err := os.ReadFile(path + ".1")
	if err != nil || string(b1) != "backup1\n" {
		t.Fatalf("rotation failure damaged .1: %q %v", b1, err)
	}
	b2, err := os.ReadFile(path + ".2")
	if err != nil || string(b2) != "backup2\n" {
		t.Fatalf("rotation failure damaged .2: %q %v", b2, err)
	}
	if temps, _ := filepath.Glob(path + ".rotate-*"); len(temps) != 0 {
		t.Fatalf("rotation failure left staging files: %v", temps)
	}
}

func TestLogSinkRollbackFailureStopsBeforeOverwriting(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (string, *logSinkT) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "panel.log")
		for name, text := range map[string]string{
			path:        "old\n",
			path + ".1": "backup1\n",
			path + ".2": "backup2\n",
		} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
		openTestLogFile(t, s, path)
		return path, s
	}
	read := func(t *testing.T, name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	staged := func(t *testing.T, path string) string {
		t.Helper()
		files, err := filepath.Glob(path + ".rotate-*")
		if err != nil || len(files) != 1 {
			t.Fatalf("staging files = %v, %v", files, err)
		}
		return files[0]
	}

	t.Run("open new file fails and restoring current fails", func(t *testing.T) {
		t.Parallel()
		path, s := setup(t)
		s.renameFile = func(from, to string) error {
			if from == path+".1" && to == path {
				return errors.New("injected current restore failure")
			}
			return os.Rename(from, to)
		}
		s.openFile = func(name string, fresh bool) (*os.File, error) {
			return nil, errors.New("injected open failure")
		}
		if _, err := s.Write([]byte("new\n")); err != nil {
			t.Fatal(err)
		}
		// Rollback must stop at .1 -> path; .2 still holds backup1 and must not
		// be moved over .1 (which is the still-open old log).
		if got := read(t, path+".1"); got != "old\n" {
			t.Fatalf(".1 = %q, want untouched full log", got)
		}
		if got := read(t, path+".2"); got != "backup1\n" {
			t.Fatalf(".2 = %q", got)
		}
		if got := read(t, staged(t, path)); got != "backup2\n" {
			t.Fatalf("staged oldest = %q", got)
		}
	})

	t.Run("current rename fails and restoring .2 fails", func(t *testing.T) {
		t.Parallel()
		path, s := setup(t)
		s.renameFile = func(from, to string) error {
			if from == path && to == path+".1" {
				return errors.New("injected current rename failure")
			}
			if from == path+".2" && to == path+".1" {
				return errors.New("injected .2 restore failure")
			}
			return os.Rename(from, to)
		}
		if _, err := s.Write([]byte("new\n")); err != nil {
			t.Fatal(err)
		}
		// Rollback must stop at .2 -> .1; restoring oldest must not overwrite .2.
		if got := read(t, path); got != "old\n" {
			t.Fatalf("current = %q", got)
		}
		if got := read(t, path+".2"); got != "backup1\n" {
			t.Fatalf(".2 = %q", got)
		}
		if got := read(t, staged(t, path)); got != "backup2\n" {
			t.Fatalf("staged oldest = %q", got)
		}
	})
}

func TestLogSinkPendingRollbackRecoveredOnNextWrite(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (string, *logSinkT) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "panel.log")
		for name, text := range map[string]string{
			path:        "old\n",
			path + ".1": "backup1\n",
			path + ".2": "backup2\n",
		} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
		openTestLogFile(t, s, path)
		return path, s
	}
	read := func(t *testing.T, name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	checkFinal := func(t *testing.T, path string) {
		t.Helper()
		if got := read(t, path); got != "ok!\n" {
			t.Fatalf("current = %q", got)
		}
		if got := read(t, path+".1"); got != "old\n" {
			t.Fatalf(".1 = %q", got)
		}
		if got := read(t, path+".2"); got != "backup1\n" {
			t.Fatalf(".2 = %q", got)
		}
		if temps, _ := filepath.Glob(path + ".rotate-*"); len(temps) != 0 {
			t.Fatalf("leftover staging files: %v", temps)
		}
	}

	t.Run("current restore failure then recovery", func(t *testing.T) {
		t.Parallel()
		path, s := setup(t)
		failOpen := true
		s.renameFile = func(from, to string) error {
			if failOpen && from == path+".1" && to == path {
				return errors.New("injected current restore failure")
			}
			return os.Rename(from, to)
		}
		s.openFile = func(name string, fresh bool) (*os.File, error) {
			if failOpen {
				return nil, errors.New("injected open failure")
			}
			return openLogMirror(name, fresh)
		}
		if _, err := s.Write([]byte("new\n")); err != nil {
			t.Fatal(err)
		}
		if got := read(t, path+".1"); got != "old\n" {
			t.Fatalf(".1 after failed rotation = %q", got)
		}
		failOpen = false
		if _, err := s.Write([]byte("ok!\n")); err != nil {
			t.Fatal(err)
		}
		checkFinal(t, path)
	})

	t.Run(".2 restore failure then recovery", func(t *testing.T) {
		t.Parallel()
		path, s := setup(t)
		fail := true
		s.renameFile = func(from, to string) error {
			if fail && from == path && to == path+".1" {
				return errors.New("injected current rename failure")
			}
			if fail && from == path+".2" && to == path+".1" {
				return errors.New("injected .2 restore failure")
			}
			return os.Rename(from, to)
		}
		if _, err := s.Write([]byte("new\n")); err != nil {
			t.Fatal(err)
		}
		if got := read(t, path); got != "old\n" {
			t.Fatalf("current after failed rotation = %q", got)
		}
		fail = false
		if _, err := s.Write([]byte("ok!\n")); err != nil {
			t.Fatal(err)
		}
		checkFinal(t, path)
	})
}

func TestLogSinkLeftoverStagingBlocksRotationAfterRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	staging := path + ".rotate-1700000000"
	for name, text := range map[string]string{
		path:        "old\n",
		path + ".2": "backup1\n",
		staging:     "backup2\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate process restart after an interrupted rotation: .1 is missing,
	// .2 holds backup1, and the staging file holds the older backup2.
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
	openTestLogFile(t, s, path)
	if !s.rotateBlocked {
		t.Fatal("leftover staging file did not block rotation")
	}
	if _, err := s.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "old\n" {
		t.Fatalf("current = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".2"); err != nil || string(b) != "backup1\n" {
		t.Fatalf(".2 = %q, %v", b, err)
	}
	if b, err := os.ReadFile(staging); err != nil || string(b) != "backup2\n" {
		t.Fatalf("staging = %q, %v", b, err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotation ran despite leftover staging: %v", err)
	}
}

func TestLogSinkMissingActiveStaysBlockedAcrossRestarts(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "panel.log")
	// The process stopped after moving .1 to .2 and the active log to .1.
	// There was no oldest backup to stage before these renames.
	for suffix, text := range map[string]string{".1": "old\n", ".2": "bak\n"} {
		if err := os.WriteFile(path+suffix, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeAfterRestart := func(line string) {
		t.Helper()
		var terminal strings.Builder
		s := &logSinkT{cap: 4, out: &terminal, fileMax: 4, fileBackups: 2}
		s.openLogFile(path)
		if s.file == nil {
			t.Fatal("log file not opened")
		}
		defer func() { s.file.Close() }()
		if _, err := s.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
		if terminal.String() != line || sinkText(s) != line {
			t.Fatal("restart interrupted terminal or live logs")
		}
	}
	check := func(suffix, want string) {
		t.Helper()
		if b, err := os.ReadFile(path + suffix); err != nil || string(b) != want {
			t.Errorf("panel.log%s = %q, %v, want %q", suffix, b, err, want)
		}
	}
	writeAfterRestart("one\n")
	check(".rotate-blocked", "")
	writeAfterRestart("two\n")
	check("", "one\n")
	check(".1", "old\n")
	check(".2", "bak\n")

	// After inspecting the backups the operator explicitly allows rotation.
	if err := os.Remove(path + ".rotate-blocked"); err != nil {
		t.Fatal(err)
	}
	writeAfterRestart("new\n")
	check("", "new\n")
	check(".1", "one\n")
	check(".2", "old\n")
}

func TestLogSinkRestartWithAlternateSpelling(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, original, configured, extra string
		interrupted                       bool
	}{
		{"staged", "panel.log", "PANEL.LOG", "panel.log.rotate-1700000000", true},
		{"uppercase marker", "panel.log", "PANEL.LOG", "PANEL.LOG.ROTATE-1700000000", true},
		{"gap", "panel.log", "PANEL.LOG", "panel.log.2", true},
		{"contiguous", "panel.log", "PANEL.LOG", "PANEL.LOG.1", false},
		{"composed marker", "caf\u00e9.log", "cafe\u0301.log", "caf\u00e9.log.rotate-blocked", true},
		{"decomposed stage", "cafe\u0301.log", "caf\u00e9.log", "cafe\u0301.log.rotate-1700000000", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			old := filepath.Join(dir, tc.original)
			path := filepath.Join(dir, tc.configured)
			extra := filepath.Join(dir, tc.extra)
			for name, text := range map[string]string{old: "old\n", extra: "bak\n"} {
				if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// The volume decides which spellings refer to the same log.
			_, err := os.Stat(path)
			independent := os.IsNotExist(err)
			if independent {
				if err := os.WriteFile(path, []byte("own\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			s := &logSinkT{out: io.Discard, fileMax: 4, fileBackups: 2}
			openTestLogFile(t, s, path)
			if _, err := s.Write([]byte("new\n")); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{path: "new\n", path + ".1": "old\n"}
			if independent {
				want[old], want[path+".1"] = "old\n", "own\n"
			} else if tc.interrupted {
				want = map[string]string{path: "old\n"}
				if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
					t.Errorf("unexpected rotation after restart: %v", err)
				}
			}
			if !tc.interrupted {
				extra = path + ".2"
			}
			want[extra] = "bak\n"
			for name, text := range want {
				if b, err := os.ReadFile(name); err != nil || string(b) != text {
					t.Errorf("%s = %q, %v, want %q", filepath.Base(name), b, err, text)
				}
			}
		})
	}
}

func TestLogSinkRotationStateWithMetacharacterPath(t *testing.T) {
	t.Parallel()
	for _, dirName := range []string{"logs[1]", "logs["} {
		t.Run(dirName, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), dirName)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "panel.log")
			for name, text := range map[string]string{
				path:        "old\n",
				path + ".1": "backup1\n",
				path + ".2": "backup2\n",
			} {
				if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
			openTestLogFile(t, s, path)
			if s.rotateBlocked {
				t.Fatal("normal rotation state unexpectedly blocked")
			}
			if _, err := s.Write([]byte("new\n")); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(path); err != nil || string(b) != "new\n" {
				t.Fatalf("current = %q, %v", b, err)
			}
		})
	}
}

func TestLogSinkLeftoverStagingWithMetacharacterPath(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "logs[1]")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "panel.log")
	staging := path + ".rotate-1700000000"
	for name, text := range map[string]string{
		path:        "old\n",
		path + ".2": "backup1\n",
		staging:     "backup2\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
	openTestLogFile(t, s, path)
	if !s.rotateBlocked {
		t.Fatal("leftover staging in metacharacter directory was not detected")
	}
	if _, err := s.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "old\n" {
		t.Fatalf("current = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".2"); err != nil || string(b) != "backup1\n" {
		t.Fatalf(".2 = %q, %v", b, err)
	}
	if b, err := os.ReadFile(staging); err != nil || string(b) != "backup2\n" {
		t.Fatalf("staging = %q, %v", b, err)
	}
}

func TestLogSinkBackupGapBlocksRotationAfterRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	// Simulate crash after .1 -> .2 while .2 was still below the cap.
	for name, text := range map[string]string{
		path:        "old\n",
		path + ".2": "backup1\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
	openTestLogFile(t, s, path)
	if !s.rotateBlocked {
		t.Fatal("backup gap did not block rotation")
	}
	if _, err := s.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "old\n" {
		t.Fatalf("current = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".2"); err != nil || string(b) != "backup1\n" {
		t.Fatalf(".2 = %q, %v", b, err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotation ran despite backup gap: %v", err)
	}
}

func TestLogSinkDateArchiveDoesNotBlockRotation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	archive := path + ".20261231"
	for name, text := range map[string]string{
		path:        "old\n",
		path + ".1": "backup1\n",
		path + ".2": "backup2\n",
		archive:     "date archive\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &logSinkT{cap: 8, out: io.Discard, fileMax: 4, fileBackups: 2}
	openTestLogFile(t, s, path)
	if s.rotateBlocked {
		t.Fatal("date archive incorrectly blocked rotation")
	}
	if _, err := s.Write([]byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new\n" {
		t.Fatalf("current = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".1"); err != nil || string(b) != "old\n" {
		t.Fatalf(".1 = %q, %v", b, err)
	}
	if b, err := os.ReadFile(path + ".2"); err != nil || string(b) != "backup1\n" {
		t.Fatalf(".2 = %q, %v", b, err)
	}
	if b, err := os.ReadFile(archive); err != nil || string(b) != "date archive\n" {
		t.Fatalf("date archive = %q, %v", b, err)
	}
}

func TestSidePersistErrorLoggedOncePerMessage(t *testing.T) {
	t.Parallel()
	s := &Server{side: newSideQuestionState()}
	errA := &pgconn.PgError{Code: "23505", Message: "row secret A"}
	errB := &pgconn.PgError{Code: "55P03", Message: "row secret B"}
	if !s.sidePersistErrorChanged("session", errA) {
		t.Fatal("first failure should log")
	}
	if s.side.persistErr["session"] != "SQLSTATE 23505" {
		t.Fatalf("stored class = %q", s.side.persistErr["session"])
	}
	if s.sidePersistErrorChanged("session", &pgconn.PgError{Code: "23505", Message: "another row"}) {
		t.Fatal("repeated same SQLSTATE must not log again")
	}
	if !s.sidePersistErrorChanged("session", errB) {
		t.Fatal("changed failure class should log")
	}
	if !s.sidePersistErrorChanged("session", errA) {
		t.Fatal("changed back failure class should log")
	}
	s.side.mu.Lock()
	delete(s.side.persistErr, "session")
	s.side.mu.Unlock()
	if !s.sidePersistErrorChanged("session", errA) {
		t.Fatal("failure after clearing should log")
	}
	if !s.sidePersistErrorChanged("other", errA) {
		t.Fatal("different session should log")
	}
}
