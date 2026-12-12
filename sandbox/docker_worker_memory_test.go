package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// newWorkerMemoryDockerBackend serves handler over a unix socket like
// newFakeDockerBackend but lets the test configure the backend.
func newWorkerMemoryDockerBackend(t *testing.T, handler http.Handler, cfg DockerConfig) *DockerBackend {
	t.Helper()
	// A short GOTMPDIR base keeps the socket path under the 104-character
	// unix limit even with long test names (the newFakeDockerBackend note).
	dir, err := os.MkdirTemp(os.Getenv("GOTMPDIR"), "artex-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	srv := &http.Server{Handler: handler, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	cfg.SocketPath = sock
	return NewDockerBackend(cfg)
}

func TestDockerWorkerMemoryBootDefault(t *testing.T) {
	// Nothing configured: the effective limit is exactly the old hardcoded
	// 2 GiB, so an existing deployment is unchanged.
	b := NewDockerBackend(DockerConfig{})
	if got := b.WorkerMemoryLimitBytes(); got != DefaultWorkerMemoryBytes {
		t.Fatalf("default worker memory = %d, want %d", got, DefaultWorkerMemoryBytes)
	}
	b.workerMemMu.Lock()
	boot := b.workerMem.bootBytes
	b.workerMemMu.Unlock()
	if boot != DefaultWorkerMemoryBytes {
		t.Fatalf("boot value = %d, want %d", boot, DefaultWorkerMemoryBytes)
	}

	// A configured limit within bounds is kept.
	b2 := NewDockerBackend(DockerConfig{WorkerMemoryLimit: 4 << 30})
	if got := b2.WorkerMemoryLimitBytes(); got != 4<<30 {
		t.Fatalf("configured worker memory = %d, want %d", got, 4<<30)
	}

	// Out-of-range values from a direct construction fall back to the
	// default instead of failing the runner.
	for _, n := range []int64{100, 1 << 20, 65 << 30} {
		b3 := NewDockerBackend(DockerConfig{WorkerMemoryLimit: n})
		if got := b3.WorkerMemoryLimitBytes(); got != DefaultWorkerMemoryBytes {
			t.Errorf("out-of-range %d kept %d, want the default", n, got)
		}
	}
	// The sentinel passes the bounds.
	b4 := NewDockerBackend(DockerConfig{WorkerMemoryLimit: WorkerMemoryUnlimited})
	if got := b4.WorkerMemoryLimitBytes(); got != WorkerMemoryUnlimited {
		t.Fatalf("unlimited = %d, want %d", got, WorkerMemoryUnlimited)
	}
}

func TestDockerSetWorkerMemoryLimitUpdatesLiveWorkers(t *testing.T) {
	f := &fakeDocker{}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.WorkerMemoryBytes != 4<<30 || apply.WorkerMemoryLimit != "4g" {
		t.Fatalf("apply = %+v, want 4g / %d bytes", apply, 4<<30)
	}
	if apply.LiveWorkers != 1 {
		t.Fatalf("LiveWorkers = %d, want 1", apply.LiveWorkers)
	}
	if len(apply.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", apply.Warnings)
	}
	if got := b.WorkerMemoryLimitBytes(); got != 4<<30 {
		t.Fatalf("effective = %d, want %d", got, 4<<30)
	}
	// The live worker was rewritten in place: Memory plus the MemorySwap the
	// daemon resolves at create, so the update is not refused.
	up, ok := f.lastUpdate()
	if !ok || up.ID != "worker-1" {
		t.Fatalf("no update recorded: %+v", up)
	}
	if up.Body["Memory"] != float64(4<<30) || up.Body["MemorySwap"] != float64(8<<30) {
		t.Fatalf("update body = %v, want Memory 4g and MemorySwap 8g", up.Body)
	}
	if tc.workerID != "worker-1" {
		t.Fatalf("workerID = %q, want it kept", tc.workerID)
	}

	// "" resets to the boot value, which rewrites the live worker too.
	apply, err = b.SetWorkerMemoryLimit(context.Background(), "")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if apply.WorkerMemoryBytes != DefaultWorkerMemoryBytes {
		t.Fatalf("reset = %d, want the boot default", apply.WorkerMemoryBytes)
	}
	up, _ = f.lastUpdate()
	if up.Body["Memory"] != float64(DefaultWorkerMemoryBytes) {
		t.Fatalf("reset update body = %v, want the boot default", up.Body)
	}
}

func TestDockerSetWorkerMemoryLimitUnlimitedRecreates(t *testing.T) {
	f := &fakeDocker{mem: map[string]int64{"worker-1": DefaultWorkerMemoryBytes}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "unlimited")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.WorkerMemoryBytes != WorkerMemoryUnlimited || apply.LiveWorkers != 1 {
		t.Fatalf("apply = %+v, want unlimited over 1 live worker", apply)
	}
	// The update API reads Memory 0 as "unset", so an unlimited worker is
	// removed instead and recreated without a limit at its next exec.
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatalf("worker not removed: %v", f.calls)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID = %q, want it cleared for recreation", tc.workerID)
	}
}

func TestDockerSetWorkerMemoryLimitWorkerGone(t *testing.T) {
	f := &fakeDocker{updateCode: map[string]int{"worker-1": http.StatusNotFound}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	// A 404 on the update means the tracked container is already gone: the
	// stale ID is cleared so the next exec recreates it with the new limit,
	// and no warning is needed.
	if len(apply.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", apply.Warnings)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID = %q, want it cleared", tc.workerID)
	}
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatalf("gone worker not removed: %v", f.calls)
	}
}

func TestDockerSetWorkerMemoryLimitUpdateFails(t *testing.T) {
	f := &fakeDocker{updateCode: map[string]int{"worker-1": http.StatusInternalServerError}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if len(apply.Warnings) != 1 {
		t.Fatalf("warnings = %v, want one", apply.Warnings)
	}
	if tc.workerID != "worker-1" {
		t.Fatalf("workerID = %q, want it kept until recreation", tc.workerID)
	}
	if got := b.WorkerMemoryLimitBytes(); got != 4<<30 {
		t.Fatalf("effective = %d: the new limit applies at the next creation", got)
	}
}

func TestDockerSetWorkerMemoryLimitInvalid(t *testing.T) {
	f := &fakeDocker{}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	for _, spec := range []string{"abc", "0.5x", "65g", "1.2.3g", ".5g"} {
		_, err := b.SetWorkerMemoryLimit(context.Background(), spec)
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("SetWorkerMemoryLimit(%q) = %v, want ErrBadRequest", spec, err)
		}
	}
	if f.seen("POST /containers/") {
		t.Fatalf("an invalid spec touched the Docker API: %v", f.calls)
	}
}

// TestDockerSetWorkerMemoryLimitUnlimitedRePushSkips is the regression for the
// repeated-Unlimited deletion: a worker already at the unlimited target must
// not be removed again — a re-push (the panel re-syncs, an operator saves the
// same value twice) must not kill the commands running inside it.
func TestDockerSetWorkerMemoryLimitUnlimitedRePushSkips(t *testing.T) {
	f := &fakeDocker{mem: map[string]int64{"worker-1": 0}} // unlimited worker
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "unlimited")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.LiveWorkers != 1 {
		t.Fatalf("LiveWorkers = %d, want the already-unlimited worker counted", apply.LiveWorkers)
	}
	if f.seen("DELETE /containers/worker-1") {
		t.Fatalf("a repeated Unlimited removed a running worker: %v", f.calls)
	}
	if tc.workerID != "worker-1" {
		t.Fatalf("workerID = %q, want it kept", tc.workerID)
	}
}

// TestDockerSetWorkerMemoryLimitSameSizeNoChurn pins the inspect-first rule
// for bounded workers: re-pushing the size a worker already runs does not
// send an update.
func TestDockerSetWorkerMemoryLimitSameSizeNoChurn(t *testing.T) {
	f := &fakeDocker{mem: map[string]int64{"worker-1": 4 << 30}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.LiveWorkers != 1 {
		t.Fatalf("LiveWorkers = %d, want 1", apply.LiveWorkers)
	}
	if _, ok := f.lastUpdate(); ok {
		t.Fatalf("a repeated set sent an update: %v", f.calls)
	}
	if tc.workerID != "worker-1" {
		t.Fatalf("workerID = %q, want it kept", tc.workerID)
	}
}

// TestDockerSetWorkerMemoryLimitInspectGone covers the inspect 404: the
// tracked container is already gone, the stale ID is cleared without a
// warning and the next exec recreates it with the new limit.
func TestDockerSetWorkerMemoryLimitInspectGone(t *testing.T) {
	f := &fakeDocker{memCode: map[string]int{"worker-1": http.StatusNotFound}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if len(apply.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none", apply.Warnings)
	}
	if apply.LiveWorkers != 1 {
		t.Fatalf("LiveWorkers = %d, want the recreated worker counted", apply.LiveWorkers)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID = %q, want it cleared", tc.workerID)
	}
	if !f.seen("DELETE /containers/worker-1") {
		t.Fatalf("gone worker not removed: %v", f.calls)
	}
}

// TestDockerSetWorkerMemoryLimitInspectFails covers an unreadable inspect:
// the worker keeps its old limit, the warning says so, and nothing running is
// touched.
func TestDockerSetWorkerMemoryLimitInspectFails(t *testing.T) {
	f := &fakeDocker{mem: map[string]int64{"worker-1": DefaultWorkerMemoryBytes}, memCode: map[string]int{"worker-1": http.StatusInternalServerError}}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{})
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	apply, err := b.SetWorkerMemoryLimit(context.Background(), "4g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if len(apply.Warnings) != 1 {
		t.Fatalf("warnings = %v, want one", apply.Warnings)
	}
	if apply.LiveWorkers != 0 {
		t.Fatalf("LiveWorkers = %d, want 0", apply.LiveWorkers)
	}
	if tc.workerID != "worker-1" {
		t.Fatalf("workerID = %q, want it kept", tc.workerID)
	}
	if _, ok := f.lastUpdate(); ok {
		t.Fatalf("an unreadable inspect still sent an update: %v", f.calls)
	}
}

// TestRunnerHealthAndConfigReportWorkerMemory pins the additive health/config
// fields the panel reconciles against: the effective limit and the boot value
// a "" spec resets to, before and after a push.
func TestRunnerHealthAndConfigReportWorkerMemory(t *testing.T) {
	f := &fakeDocker{}
	b := newWorkerMemoryDockerBackend(t, f, DockerConfig{WorkerMemoryLimit: 4 << 30})
	rs, err := NewRunnerServer("tok", "test-v1", b)
	if err != nil {
		t.Fatalf("NewRunnerServer: %v", err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	cl := NewClient(srv.URL, "tok")

	h, err := cl.Health(context.Background())
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if h.WorkerMemoryBytes != 4<<30 || h.WorkerMemoryBootBytes != 4<<30 {
		t.Fatalf("health = %+v, want bytes and boot 4 GiB", h)
	}

	apply, err := cl.SetWorkerMemoryLimit(context.Background(), "8g")
	if err != nil {
		t.Fatalf("SetWorkerMemoryLimit: %v", err)
	}
	if apply.WorkerMemoryBytes != 8<<30 || apply.WorkerMemoryBootBytes != 4<<30 {
		t.Fatalf("apply = %+v, want 8 GiB effective over the 4 GiB boot", apply)
	}

	h, err = cl.Health(context.Background())
	if err != nil {
		t.Fatalf("Health after push: %v", err)
	}
	if h.WorkerMemoryBytes != 8<<30 || h.WorkerMemoryBootBytes != 4<<30 {
		t.Fatalf("health after push = %+v, want 8 GiB effective, 4 GiB boot", h)
	}

	cfg, err := cl.WorkerMemoryConfig(context.Background())
	if err != nil {
		t.Fatalf("WorkerMemoryConfig: %v", err)
	}
	if cfg.WorkerMemoryBytes != 8<<30 || cfg.WorkerMemoryBootBytes != 4<<30 || cfg.WorkerMemoryLimit != "8g" {
		t.Fatalf("config = %+v, want 8g effective over the 4 GiB boot", cfg)
	}
}

// captureWorkerCreate runs ensureTask against a fake and returns the worker
// container's create body, the way TestDockerBackendWorkerPythonBytecodeEnv
// captures the worker env.
func captureWorkerCreate(t *testing.T, cfg DockerConfig) map[string]any {
	t.Helper()
	var mu sync.Mutex
	var workerHostConfig map[string]any
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"Name": "egress-net", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
				{"Name": "artex-task-tmem", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.31.0.0/24", "Gateway": "172.31.0.1"}}}},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tmem"}})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/create":
			var spec struct {
				HostConfig map[string]any
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			if strings.HasPrefix(r.URL.Query().Get("name"), "artex-worker-") {
				mu.Lock()
				workerHostConfig = spec.HostConfig
				mu.Unlock()
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	b := newWorkerMemoryDockerBackend(t, handler, cfg)
	if _, err := b.ensureTask(context.Background(), "tmem", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if workerHostConfig == nil {
		t.Fatal("no worker container was created")
	}
	return workerHostConfig
}

func TestDockerWorkerCreateCarriesMemoryLimit(t *testing.T) {
	// Default configuration: the create spec carries exactly the old
	// hardcoded 2 GiB and no MemorySwap, byte-identical to the pre-setting
	// container spec.
	host := captureWorkerCreate(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	if host["Memory"] != float64(DefaultWorkerMemoryBytes) {
		t.Fatalf("default create Memory = %v, want %d", host["Memory"], DefaultWorkerMemoryBytes)
	}
	if _, ok := host["MemorySwap"]; ok {
		t.Fatalf("default create carries MemorySwap %v; the daemon resolves it at create", host["MemorySwap"])
	}

	// A configured limit reaches the create spec.
	host = captureWorkerCreate(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir(), WorkerMemoryLimit: 4 << 30})
	if host["Memory"] != float64(4<<30) {
		t.Fatalf("configured create Memory = %v, want %d", host["Memory"], 4<<30)
	}

	// Unlimited omits the key entirely: Docker's default is no limit.
	host = captureWorkerCreate(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir(), WorkerMemoryLimit: WorkerMemoryUnlimited})
	if _, ok := host["Memory"]; ok {
		t.Fatalf("unlimited create carries Memory = %v, want the key omitted", host["Memory"])
	}
}
