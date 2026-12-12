package sandbox

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// workerMemoryLimit starts one task against a fake Docker API and returns the
// worker container's declared memory limit in bytes.
func workerMemoryLimit(t *testing.T, cfg DockerConfig) int64 {
	t.Helper()
	wsRoot, auditRoot, _, _, _ := extraBindsTestDirs(t)
	cfg.WorkspaceRoot = wsRoot
	cfg.AuditRoot = auditRoot

	var mu sync.Mutex
	var got int64
	b := newExtraBindsBackend(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": []map[string]string{}})
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{{
				"Name":   DefaultEgressNet,
				"Driver": "bridge",
				"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
			}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			_, _ = w.Write([]byte("{}"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				var spec struct {
					HostConfig struct {
						Memory int64
					}
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				got = spec.HostConfig.Memory
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))

	if _, err := b.ensureTask(context.Background(), "t1", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return got
}

// The 2 GiB default is what every deployment has today, so an unset knob must
// keep the exact same spec.
func TestWorkerMemoryLimitKeepsTheTwoGiBDefault(t *testing.T) {
	if got := workerMemoryLimit(t, DockerConfig{}); got != int64(DefaultWorkerMemoryMiB)<<20 {
		t.Fatalf("worker Memory = %d, want the %d MiB default", got, DefaultWorkerMemoryMiB)
	}
}

// #1331: a task whose greps or MCP servers are OOM-killed at 2 GiB needs a way
// to raise the limit without patching the runner.
func TestWorkerMemoryLimitFollowsTheConfiguredValue(t *testing.T) {
	if got := workerMemoryLimit(t, DockerConfig{WorkerMemoryMiB: 6144}); got != int64(6144)<<20 {
		t.Fatalf("worker Memory = %d, want %d", got, int64(6144)<<20)
	}
}
