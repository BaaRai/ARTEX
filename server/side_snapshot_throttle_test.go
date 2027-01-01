package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/jackc/pgx/v5/pgconn"
)

// Drive the ticker explicitly so the test controls each checkpoint boundary.
func sideSnapshotServer(t *testing.T) *Server {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return &Server{m: m, ctx: t.Context(), side: newSideQuestionState()}
}

func sideConversationSnapshot(t *testing.T, s *Server) sidequestion.Snapshot {
	t.Helper()
	conv, err := s.m.pg.CreateConversation("mainagent", "side checkpoint", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteConversation(conv.ID) })
	return sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: conv.ID}, RunID: 1, Version: 1, CapturedAt: time.Now()}
}

// Exercise failures through the actual recovery, checkpoint and answer writers
// without installing triggers in the shared test database.
type sideLogFailureConnector struct{}

func (sideLogFailureConnector) Driver() driver.Driver { return nil }
func (sideLogFailureConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, &pgconn.PgError{Code: "23505", Message: "private row fixture"}
}

func TestSidePersistenceErrorsStayOutOfLogMirror(t *testing.T) {
	raw := sql.OpenDB(sideLogFailureConnector{})
	defer raw.Close()
	sink, terminal := captureLogSink(t)
	path := filepath.Join(t.TempDir(), "panel.log")
	sink.openLogFile(path)
	if sink.file == nil {
		t.Fatal("log file not opened")
	}
	defer sink.file.Close()
	ctx, stop := context.WithCancel(t.Context())
	s := &Server{ctx: ctx, m: &Manager{pg: &db.DB{DB: raw}}}
	s.initSideQuestions()
	stop()
	<-s.side.done

	snap := sidequestion.Snapshot{Parent: sidequestion.Parent{ConversationID: 1}, RunID: 1, Version: 1}
	s.side.publish(snap)
	for range 3 {
		if err := s.flushSideSnapshotsAt(t.Context(), time.Time{}, 0); err == nil {
			t.Fatal("expected failed checkpoint")
		}
	}
	// The failed memory read prevents a provider call. Final saves still retry.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.runSide(ctx, cancel, sidequestion.Exchange{ID: "fixture"}, snap.Parent, nil, snap, "")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"file": string(b), "terminal": terminal.String(), "live": sinkText(sink)} {
		if strings.Contains(text, "private row fixture") {
			t.Errorf("%s contains the raw driver error", name)
		}
		for _, msg := range []string{"recover: SQLSTATE 23505", "checkpoint persistence: SQLSTATE 23505", "answer persistence: SQLSTATE 23505"} {
			if n := strings.Count(text, msg); n != 1 {
				t.Errorf("%s logged %q %d times, want once", name, msg, n)
			}
		}
	}
}

func TestSideSnapshotThrottleAndForcedFlush(t *testing.T) {
	s := sideSnapshotServer(t)
	snap := sideConversationSnapshot(t, s)
	key := snap.Parent.Key()
	check := func(at time.Time, want int64) {
		t.Helper()
		if err := s.flushSideSnapshotsAt(t.Context(), at, 0); err != nil {
			t.Fatal(err)
		}
		got, err := s.m.pg.SideSnapshot(t.Context(), key)
		if err != nil || got == nil || got.Version != want {
			t.Fatalf("stored snapshot: %+v %v, want version %d", got, err, want)
		}
	}
	s.side.publish(snap)
	s.side.persistErr[key] = "SQLSTATE 23505"
	check(time.Now(), 1)
	if _, ok := s.side.persistErr[key]; ok {
		t.Fatal("successful save did not clear prior checkpoint error")
	}
	last := s.side.persistedAt[key]
	if last.IsZero() {
		t.Fatal("missing checkpoint completion time")
	}
	snap.Version = 2
	s.side.publish(snap)
	check(last.Add(5*time.Second-time.Nanosecond), 1)
	if got, err := s.sideSnapshot(t.Context(), snap.Parent); err != nil || got == nil || got.Version != 2 {
		t.Fatalf("latest context unavailable during throttle: %+v %v", got, err)
	}
	snap.Version = 3
	s.side.publish(snap)
	check(last.Add(5*time.Second), 3)
	snap.Version = 4
	s.side.publish(snap)
	check(s.side.persistedAt[key].Add(time.Second), 3)
	check(time.Time{}, 4)
}

func TestSideSnapshotWaitFlushesPending(t *testing.T) {
	s := sideSnapshotServer(t)
	snap := sideConversationSnapshot(t, s)
	s.side.publish(snap)
	// A new run can publish version 1 while the previous run's write is in
	// flight. Neither its completion nor late events may clear the new run.
	if err := lockSideCommands(t.Context(), s.side); err != nil {
		t.Fatal(err)
	}
	next := snap
	next.RunID = 2
	s.side.publish(next)
	err := s.saveSideSnapshot(t.Context(), snap)
	s.unlockSideCommands()
	if err != nil {
		t.Fatal(err)
	}
	snap.Version++
	s.side.publish(snap)
	if err := s.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := s.m.pg.SideSnapshot(t.Context(), snap.Parent.Key())
	if err != nil || got == nil || got.RunID != 2 || got.Version != 1 {
		t.Fatalf("Wait did not flush pending checkpoint: %+v %v", got, err)
	}
}

func TestSideSnapshotWaitReportsPersistenceFailure(t *testing.T) {
	s := sideSnapshotServer(t)
	snap := sideConversationSnapshot(t, s)
	snap.CapturedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) // cannot marshal to JSON
	s.side.publish(snap)
	if err := s.Wait(t.Context()); err == nil {
		t.Fatal("Wait ignored persistence failure")
	}
	if _, pending := s.side.pending[snap.Parent.Key()]; !pending {
		t.Fatal("failed checkpoint was lost")
	}
	snap.Version++
	snap.CapturedAt = time.Now()
	s.side.publish(snap)
	if err := s.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := s.m.pg.SideSnapshot(t.Context(), snap.Parent.Key())
	if err != nil || got == nil || got.Version != 2 {
		t.Fatalf("retry lost newer checkpoint: %+v %v", got, err)
	}
}

func TestSideSnapshotWaitRespectsContextWhileLocked(t *testing.T) {
	s := sideSnapshotServer(t)
	if err := lockSideCommands(t.Context(), s.side); err != nil {
		t.Fatal(err)
	}
	defer s.unlockSideCommands()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if err := s.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Wait error=%v, want context deadline exceeded", err)
	}
}

func TestDrainTaskSideQuestionsIgnoresOtherTaskFailure(t *testing.T) {
	s := sideSnapshotServer(t)
	task, err := s.m.CreateTask("side drain", "context", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(id) })
	parent := sidequestion.Parent{TaskID: id, ExplorationID: task.ExpID}
	s.side.publish(sidequestion.Snapshot{Parent: parent, RunID: 1, Version: 1, CapturedAt: time.Now()})
	otherTask, err := s.m.CreateTask("other task", "context", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID := mustTaskID(t, otherTask.ID)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(otherID) })
	other := sidequestion.Snapshot{
		Parent: sidequestion.Parent{TaskID: otherID, ExplorationID: otherTask.ExpID},
		RunID:  1, Version: 1, CapturedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	s.side.publish(other)
	if err := s.drainTaskSideQuestions(t.Context(), task.ID); err != nil {
		t.Fatalf("drain blocked by unrelated session: %v", err)
	}
	if got, err := s.m.pg.SideSnapshot(t.Context(), parent.Key()); err != nil || got == nil || got.Version != 1 {
		t.Fatalf("task checkpoint not persisted: %+v %v", got, err)
	}
	if _, pending := s.side.pending[other.Parent.Key()]; !pending {
		t.Fatal("drain dropped unrelated checkpoint")
	}
	if err := s.drainTaskSideQuestions(t.Context(), otherTask.ID); err == nil {
		t.Fatal("archive drain ignored its own failed write")
	}
}

type sideRequestBody func([]byte) (int, error)

func (read sideRequestBody) Read(buf []byte) (int, error) { return read(buf) }

func TestSideSnapshotPublishedDuringRequest(t *testing.T) {
	skipWithoutDSN(t)
	f := newSideHTTPFixture(t)
	p, _ := f.conversation(t)
	ctx, deps := sidequestion.Attach(f.s.ctx, p, harness.QueryDeps{}, f.s.llmDirect)
	// Publish the first context while the request body is still arriving.
	body := sideRequestBody(func(buf []byte) (int, error) {
		for range deps.CallModel(ctx, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("during upload")}}) {
			break
		}
		return copy(buf, `{"question":"side","client_request_id":"upload"}`), io.EOF
	})
	w := httptest.NewRecorder()
	f.s.handleSideQuestions(w, httptest.NewRequest("POST", "/", body), p)
	if w.Code != 202 {
		t.Fatalf("admission: %d %s", w.Code, w.Body)
	}
	snap, err := f.m.pg.SideSnapshot(t.Context(), p.Key())
	if err != nil || snap == nil || snap.Request.Messages[0].Text() != "during upload" {
		t.Fatalf("checkpoint at admission: %+v, %v", snap, err)
	}
	f.s.side.mu.Lock()
	_, pending := f.s.side.pending[p.Key()]
	f.s.side.mu.Unlock()
	if pending {
		t.Fatal("already persisted checkpoint is still queued")
	}
}
