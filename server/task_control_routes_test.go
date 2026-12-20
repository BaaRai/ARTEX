package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

func TestWorkerControlRoutes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"action":"pause"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// The single-worker route is still registered and reaches its JSON handler.
	single := request("/api/tasks/missing/intents/1/control")
	if single.Code != http.StatusNotFound || !strings.Contains(single.Body.String(), `"error":"task not found"`) {
		t.Fatalf("single control route unavailable: status=%d body=%s", single.Code, single.Body.String())
	}

	// The former batch route must fall through the mux instead of reaching a task handler.
	batch := request("/api/tasks/missing/intents/control/batch")
	if batch.Code != http.StatusNotFound || !strings.Contains(batch.Body.String(), "404 page not found") {
		t.Fatalf("batch control route still registered: status=%d body=%s", batch.Code, batch.Body.String())
	}
}

// actorControlServer is a server with a PostgreSQL task manager and the
// in-memory session store of memPrincipalFixture, so a pause runs for real
// and the request carries a session principal. newTask creates a task that
// the test deletes afterwards.
func actorControlServer(t *testing.T) (f *principalFixture, newTask func() *Task) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	adm := newAdmissionTestServer(m, nil)
	f = memPrincipalFixture(t)
	f.s.m, f.s.engine, f.s.ctx = m, adm.engine, adm.ctx
	f.s.chatBusy, f.s.chatCancel = adm.chatBusy, adm.chatCancel
	newTask = func() *Task {
		t.Helper()
		task, err := m.CreateTask("actor attribution", "test lifecycle only", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id := mustTaskID(t, task.ID)
		t.Cleanup(func() {
			if err := m.pg.DeleteTask(id); err != nil {
				t.Error(err)
			}
		})
		return task
	}
	return f, newTask
}

// (a) POST /api/tasks/{id}/control logs who paused the task: the session's
// user and a fingerprint of the session, never the session id.
func TestTaskControlPauseLogsActor(t *testing.T) {
	f, newTask := actorControlServer(t)
	now := time.Now()
	jti := f.session(t, f.artex, now.Add(time.Hour))
	tok := signed(t, f.s.jwtKey, claimsFor(f.artex.Username, jti, 3, now, now.Add(time.Hour)))
	mux := newAPIMux()
	f.s.handle(mux, "POST /api/tasks/{id}/control", perm.Authenticated, f.s.control)
	h := f.s.handlerFor(mux)
	pause := func(task *Task, forwardedFor string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/tasks/"+task.ID+"/control", strings.NewReader(`{"action":"pause"}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		if forwardedFor != "" {
			r.Header.Set("X-Forwarded-For", forwardedFor)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("pause status %d body=%s", w.Code, w.Body.String())
		}
	}
	wantLine := func(task *Task, ip string) string {
		return fmt.Sprintf(` task_id=%s action=paused cause=%s cause_code=paused_by_user source=user_http actor=user actor_user_id=1 actor_username=ARTEX actor_session=%s actor_method=password actor_ip=%s`,
			task.ID, strconv.Quote(agent.AbortPausedByUser.Error()), sessionTag(jti), ip)
	}
	buf := captureSlog(t)

	plain := newTask()
	pause(plain, "")
	line := logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+plain.ID+" ")
	if want := wantLine(plain, "192.0.2.1"); !strings.HasSuffix(line, want) {
		t.Fatalf("pause log line:\n%s\nwant suffix:\n%s", line, want)
	}

	// Negative twin: a client-sent X-Forwarded-For without a trusted proxy
	// does not change actor_ip.
	spoofed := newTask()
	pause(spoofed, "10.9.9.9")
	line = logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+spoofed.ID+" ")
	if want := wantLine(spoofed, "192.0.2.1"); !strings.HasSuffix(line, want) {
		t.Fatalf("spoofed X-Forwarded-For moved actor_ip:\n%s\nwant suffix:\n%s", line, want)
	}

	// Positive twin: behind a trusted proxy the forwarded client is the actor.
	f.s.trustedProxies = actorTestProxy
	proxied := newTask()
	pause(proxied, "10.9.9.9")
	line = logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+proxied.ID+" ")
	if want := wantLine(proxied, "10.9.9.9"); !strings.HasSuffix(line, want) {
		t.Fatalf("trusted proxy client missing from actor_ip:\n%s\nwant suffix:\n%s", line, want)
	}

	for _, secret := range []string{jti, tok} {
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("log carries the session credential %q:\n%s", secret, buf.String())
		}
	}
}

// (b) A pause the server makes on its own names the component and the cause.
func TestTaskControlSystemPauseLogsSource(t *testing.T) {
	f, newTask := actorControlServer(t)
	task := newTask()
	buf := captureSlog(t)
	result, err := f.s.applyTaskControlWithCause(task, "pause", systemActor("orchestrator"), agent.AbortPausedByOrchestrator)
	if err != nil || !result.Paused {
		t.Fatalf("pause: result=%+v err=%v", result, err)
	}
	line := logLineWith(t, buf, `msg="[task] task state changed"`, " task_id="+task.ID+" ")
	want := fmt.Sprintf(` task_id=%s action=paused cause=%s cause_code=paused_by_orchestrator actor=system source=orchestrator`,
		task.ID, strconv.Quote(agent.AbortPausedByOrchestrator.Error()))
	if !strings.HasSuffix(line, want) {
		t.Fatalf("system pause log line:\n%s\nwant suffix:\n%s", line, want)
	}
}
