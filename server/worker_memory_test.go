package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// newWorkerMemoryFixture builds the minimal panel server for the worker
// memory settings API: a real PostgreSQL (skipped without a DSN, like the
// other settings tests), a stub runner client and a request helper. It
// returns the request helper, the server and the database handle.
func newWorkerMemoryFixture(t *testing.T, stub *stubSandboxClient, mode string) (func(method, path, body string) *httptest.ResponseRecorder, *Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// Restore the stored override whatever the test writes.
	old, present, err := d.GetSetting(settingWorkerMemoryLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = d.SetSetting(settingWorkerMemoryLimit, old)
		} else {
			_, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkerMemoryLimit)
		}
	})

	m := &Manager{pg: d}
	s := &Server{m: m, sandboxMode: mode, sandboxClient: stub, jwtKey: []byte("worker-memory-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	return send, s, d
}

// decodeSettings unmarshals a response into a fresh value: a reused variable
// would keep a previous runner pointer when the response omits the key.
func decodeSettings(t *testing.T, w *httptest.ResponseRecorder) WorkerMemorySettings {
	t.Helper()
	var got WorkerMemorySettings
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestWorkerMemorySettingsAPI(t *testing.T) {
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes},
		memCfg: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "2g", WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes},
		memSetResp: sandbox.WorkerMemoryApply{
			WorkerMemoryConfig: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "4g", WorkerMemoryBytes: 4 << 30},
			LiveWorkers:        2,
		},
	}
	send, _, pg := newWorkerMemoryFixture(t, stub, sandbox.ModeRequired)

	// The default: nothing stored, the runner reports its boot value.
	w := send("GET", "/api/settings/worker-memory", "")
	if w.Code != 200 {
		t.Fatalf("GET default: %d %s", w.Code, w.Body)
	}
	defaultState := decodeSettings(t, w)
	if defaultState.WorkerMemoryLimit != "" {
		t.Errorf("default stored spec = %q, want empty", defaultState.WorkerMemoryLimit)
	}
	if defaultState.Runner == nil || !defaultState.Runner.Reachable || defaultState.Runner.WorkerMemoryBytes != sandbox.DefaultWorkerMemoryBytes {
		t.Errorf("default runner state = %+v", defaultState.Runner)
	}

	// Saving a size pushes it to the runner and reports the applied state.
	w = send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"4g"}`)
	if w.Code != 200 {
		t.Fatalf("PUT 4g: %d %s", w.Code, w.Body)
	}
	pushed := decodeSettings(t, w)
	if pushed.WorkerMemoryLimit != "4g" {
		t.Errorf("stored = %q, want 4g", pushed.WorkerMemoryLimit)
	}
	if pushed.Runner == nil || pushed.Runner.WorkerMemoryBytes != 4<<30 {
		t.Errorf("pushed runner state = %+v", pushed.Runner)
	}
	if stored, _, _ := pg.GetSetting(settingWorkerMemoryLimit); stored != "4g" {
		t.Errorf("persisted = %q, want 4g", stored)
	}
	if len(stub.memSets) != 1 || stub.memSets[0] != "4g" {
		t.Errorf("runner pushes = %v, want [4g]", stub.memSets)
	}

	// Unlimited is an explicit opt-in that survives the round trip.
	w = send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"unlimited"}`)
	if w.Code != 200 {
		t.Fatalf("PUT unlimited: %d %s", w.Code, w.Body)
	}
	if stored, _, _ := pg.GetSetting(settingWorkerMemoryLimit); stored != "unlimited" {
		t.Errorf("persisted = %q, want unlimited", stored)
	}

	// "" resets the runner to its boot value.
	w = send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":""}`)
	if w.Code != 200 {
		t.Fatalf("PUT reset: %d %s", w.Code, w.Body)
	}
	if len(stub.memSets) != 3 || stub.memSets[2] != "" {
		t.Errorf("runner pushes = %v, want the reset last", stub.memSets)
	}

	// Invalid bodies are refused before anything is written.
	for _, body := range []string{`{}`, `{"worker_memory_limit":null}`, `{"worker_memory_limit":4}`, `{"worker_memory_limit":"abc"}`, `{"worker_memory_limit":"65g"}`, `invalid`} {
		if w := send("PUT", "/api/settings/worker-memory", body); w.Code != 400 {
			t.Errorf("PUT %s returned %d, want 400", body, w.Code)
		}
	}
	if stored, _, _ := pg.GetSetting(settingWorkerMemoryLimit); stored != "" {
		t.Errorf("invalid save changed the stored spec to %q", stored)
	}
	if len(stub.memSets) != 3 {
		t.Errorf("invalid save pushed to the runner: %v", stub.memSets)
	}

	// A push failure keeps the stored value and reports the runner error.
	stub.mu.Lock()
	stub.memSetEr = sandbox.ErrRunnerUnavailable
	stub.memSetResp = sandbox.WorkerMemoryApply{}
	stub.mu.Unlock()
	w = send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"8g"}`)
	if w.Code != 200 {
		t.Fatalf("PUT with a failed push: %d %s", w.Code, w.Body)
	}
	failedPush := decodeSettings(t, w)
	if failedPush.WorkerMemoryLimit != "8g" || failedPush.Runner == nil || failedPush.Runner.Reachable || failedPush.Runner.Error == "" {
		t.Errorf("failed push state = %q / %+v", failedPush.WorkerMemoryLimit, failedPush.Runner)
	}
	if stored, _, _ := pg.GetSetting(settingWorkerMemoryLimit); stored != "8g" {
		t.Errorf("failed push unsaved the spec: %q", stored)
	}

	// Sandbox off: the value is stored, no runner contact at all.
	stubOff := &stubSandboxClient{}
	sendOff, _, _ := newWorkerMemoryFixture(t, stubOff, sandbox.ModeOff)
	w = sendOff("GET", "/api/settings/worker-memory", "")
	if w.Code != 200 {
		t.Fatalf("GET off: %d %s", w.Code, w.Body)
	}
	offState := decodeSettings(t, w)
	if offState.Runner != nil {
		t.Errorf("sandbox off reports a runner state: %+v", offState.Runner)
	}
	w = sendOff("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"4g"}`)
	if w.Code != 200 || len(stubOff.memSets) != 0 {
		t.Errorf("sandbox off PUT: %d %s, pushes %v", w.Code, w.Body, stubOff.memSets)
	}
}

// TestWorkerMemorySyncOnTaskStart verifies the task-start re-sync: a runner
// restart falls back to its boot value, and the stored override is re-pushed
// when the runner reports a different effective limit.
func TestWorkerMemorySyncOnTaskStart(t *testing.T) {
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes},
		memCfg: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "2g", WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes},
	}
	send, s, pg := newWorkerMemoryFixture(t, stub, sandbox.ModeRequired)

	// No override stored: the runner's boot value stands, no push.
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 0 {
		t.Fatalf("no override stored but the runner was pushed: %v", stub.memSets)
	}

	// A stored override the runner has not applied yet is re-pushed.
	if w := send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"4g"}`); w.Code != 200 {
		t.Fatalf("PUT 4g: %d %s", w.Code, w.Body)
	}
	stub.mu.Lock()
	stub.memSets = nil
	stub.memSetResp = sandbox.WorkerMemoryApply{}
	stub.health = sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes} // the runner restarted
	stub.mu.Unlock()
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 1 || stub.memSets[0] != "4g" {
		t.Fatalf("task start did not re-push the override: %v", stub.memSets)
	}

	// The runner now reports the stored limit: nothing more to push.
	stub.mu.Lock()
	stub.memSets = nil
	stub.health.WorkerMemoryBytes = 4 << 30
	stub.mu.Unlock()
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 0 {
		t.Fatalf("matching limit was re-pushed anyway: %v", stub.memSets)
	}

	// An invalid stored spec is logged and skipped, never pushed.
	stub.mu.Lock()
	stub.memSets = nil
	stub.health.WorkerMemoryBytes = sandbox.DefaultWorkerMemoryBytes
	stub.mu.Unlock()
	if err := pg.SetSetting(settingWorkerMemoryLimit, "65g"); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 0 {
		t.Fatalf("an invalid stored spec was pushed: %v", stub.memSets)
	}
}

// TestSyncRunnerWorkerMemoryStartup verifies the panel-startup re-push: the
// stored override reaches a runner that restarted, read through the runner's
// own configuration endpoint because no health response is at hand.
func TestSyncRunnerWorkerMemoryStartup(t *testing.T) {
	stub := &stubSandboxClient{
		memCfg: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "2g", WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes},
	}
	send, s, _ := newWorkerMemoryFixture(t, stub, sandbox.ModeRequired)

	// Nothing stored: no runner contact.
	s.SyncRunnerWorkerMemory(context.Background())
	if len(stub.memSets) != 0 {
		t.Fatalf("nothing stored but the runner was pushed: %v", stub.memSets)
	}

	// A stored override the runner has not applied is re-pushed.
	if w := send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"8g"}`); w.Code != 200 {
		t.Fatalf("PUT 8g: %d %s", w.Code, w.Body)
	}
	stub.mu.Lock()
	stub.memSets = nil
	stub.memSetResp = sandbox.WorkerMemoryApply{}
	stub.mu.Unlock()
	s.SyncRunnerWorkerMemory(context.Background())
	if len(stub.memSets) != 1 || stub.memSets[0] != "8g" {
		t.Fatalf("startup did not re-push the override: %v", stub.memSets)
	}

	// The runner already reports the stored limit: no push.
	stub.mu.Lock()
	stub.memSets = nil
	stub.memCfg = sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "8g", WorkerMemoryBytes: 8 << 30}
	stub.mu.Unlock()
	s.SyncRunnerWorkerMemory(context.Background())
	if len(stub.memSets) != 0 {
		t.Fatalf("a matching startup sync pushed anyway: %v", stub.memSets)
	}
}

// TestWorkerMemoryPushWarningsReachTheResponse pins the P1 fix for the
// silent-success page: a live worker the runner could not rewrite comes back
// as a warning on the settings response, not a bare success.
func TestWorkerMemoryPushWarningsReachTheResponse(t *testing.T) {
	stub := &stubSandboxClient{
		memSetResp: sandbox.WorkerMemoryApply{
			WorkerMemoryConfig: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "4g", WorkerMemoryBytes: 4 << 30},
			Warnings:           []string{"task 7: worker keeps its old limit until it is recreated: HTTP 500"},
		},
	}
	send, _, _ := newWorkerMemoryFixture(t, stub, sandbox.ModeRequired)
	w := send("PUT", "/api/settings/worker-memory", `{"worker_memory_limit":"4g"}`)
	if w.Code != 200 {
		t.Fatalf("PUT: %d %s", w.Code, w.Body)
	}
	got := decodeSettings(t, w)
	if got.Runner == nil || len(got.Runner.Warnings) != 1 || !strings.Contains(got.Runner.Warnings[0], "task 7") {
		t.Fatalf("runner state = %+v, want the live-worker warning", got.Runner)
	}
}

// TestWorkerMemoryResetSync covers the stored-"" case of the re-sync: a reset
// whose push failed leaves the runner above its boot value, and the next sync
// re-resets it. The boot value comes from the runner's own report — the panel
// cannot know it.
func TestWorkerMemoryResetSync(t *testing.T) {
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryBytes: 8 << 30, WorkerMemoryBootBytes: sandbox.DefaultWorkerMemoryBytes},
		memCfg: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "8g", WorkerMemoryBytes: 8 << 30, WorkerMemoryBootBytes: sandbox.DefaultWorkerMemoryBytes},
	}
	_, s, pg := newWorkerMemoryFixture(t, stub, sandbox.ModeRequired)

	// A failed reset: the stored value is "" but the runner still runs 8g.
	if err := pg.SetSetting(settingWorkerMemoryLimit, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 1 || stub.memSets[0] != "" {
		t.Fatalf("the failed reset was not re-applied: %v", stub.memSets)
	}

	// The runner now reports its boot value: nothing more to push.
	stub.mu.Lock()
	stub.memSets = nil
	stub.health.WorkerMemoryBytes = sandbox.DefaultWorkerMemoryBytes
	stub.memCfg.WorkerMemoryBytes = sandbox.DefaultWorkerMemoryBytes
	stub.mu.Unlock()
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 0 {
		t.Fatalf("a clean runner was re-reset anyway: %v", stub.memSets)
	}

	// No stored row at all: no runner contact.
	stub.mu.Lock()
	stub.memSets = nil
	stub.mu.Unlock()
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkerMemoryLimit); err != nil {
		t.Fatal(err)
	}
	if err := s.checkSandboxReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(stub.memSets) != 0 {
		t.Fatalf("an unstored setting pushed anyway: %v", stub.memSets)
	}
}

// TestWorkerMemorySyncOnTaskResume verifies the resume-path re-sync: a resumed
// task execs on the worker it already has, so the stored override is re-pushed
// the way a task start does it.
func TestWorkerMemorySyncOnTaskResume(t *testing.T) {
	stub := &stubSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes, WorkerMemoryBootBytes: sandbox.DefaultWorkerMemoryBytes},
		memCfg: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "2g", WorkerMemoryBytes: sandbox.DefaultWorkerMemoryBytes, WorkerMemoryBootBytes: sandbox.DefaultWorkerMemoryBytes},
		memSetResp: sandbox.WorkerMemoryApply{
			WorkerMemoryConfig: sandbox.WorkerMemoryConfig{WorkerMemoryLimit: "8g", WorkerMemoryBytes: 8 << 30, WorkerMemoryBootBytes: sandbox.DefaultWorkerMemoryBytes},
		},
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	old, present, err := m.pg.GetSetting(settingWorkerMemoryLimit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = m.pg.SetSetting(settingWorkerMemoryLimit, old)
		} else {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingWorkerMemoryLimit)
		}
	})
	if err := m.pg.SetSetting(settingWorkerMemoryLimit, "8g"); err != nil {
		t.Fatal(err)
	}

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = stub
	t.Cleanup(func() { stopTestServer(t, s, cancel) })

	task, err := m.CreateTask("resume memory sync", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })
	tk, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task not found in the manager")
	}

	if _, err := s.applyTaskControl(tk, "pause"); err != nil {
		t.Fatalf("pause: %v", err)
	}
	stub.mu.Lock()
	stub.memSets = nil
	stub.mu.Unlock()
	if _, err := s.applyTaskControl(tk, "resume"); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if len(stub.memSets) != 1 || stub.memSets[0] != "8g" {
		t.Fatalf("resume did not re-push the override: %v", stub.memSets)
	}
}
