package sandbox

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// denyDocker is a Docker API fake that keeps the Env of every egress proxy it
// is asked to create. MCP containers cannot be created on it (500), so an MCP
// call stops right after the task's proxy and worker are in place.
type denyDocker struct {
	mu      sync.Mutex
	proxies [][]string
	// mcpOK opts in to MCP container creation and bridge-exec capture for
	// payload-inspection tests; the default keeps the "no MCP container" 500.
	mcpOK     bool
	execArgvs [][]string
	// failProxyDeletes makes DELETE of a LIVE egress proxy container fail
	// (absent-container deletes still succeed), for tracking-integrity tests.
	failProxyDeletes bool
	// staleProxy makes the tracked egress proxy container disappear behind
	// the backend's back: its start 404s (the fast path sees it dead) and
	// its ID-targeted DELETE fails, for the stale-tracking branch of the
	// removal-integrity test. Opt-in per fixture; default off.
	staleProxy bool
}

func (f *denyDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/networks":
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Name": DefaultEgressNet, "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Internal": true,
			"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: strings.TrimPrefix(p, "/networks/artex-task-")},
		})
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
	case r.Method == http.MethodPost && p == "/containers/create":
		var spec struct{ Env []string }
		_ = json.NewDecoder(r.Body).Decode(&spec)
		name := r.URL.Query().Get("name")
		switch {
		case strings.HasPrefix(name, "artex-egress-"):
			f.mu.Lock()
			f.proxies = append(f.proxies, spec.Env)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case strings.HasPrefix(name, "artex-worker-"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
		case strings.HasPrefix(name, "artex-mcp-"):
			if !f.mcpOK {
				http.Error(w, "no MCP container on this fake", http.StatusInternalServerError)
				break
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "mcp-1"})
		default:
			http.Error(w, "no MCP container on this fake", http.StatusInternalServerError)
		}
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/exec"):
		// The bridge argv is the payload under inspection; capture it and let
		// the exec fail so CallMCP returns without a stream.
		if !f.mcpOK {
			http.Error(w, "no exec on this fake", http.StatusInternalServerError)
			break
		}
		var spec struct {
			Cmd []string `json:"Cmd"`
		}
		_ = json.NewDecoder(r.Body).Decode(&spec)
		f.mu.Lock()
		f.execArgvs = append(f.execArgvs, spec.Cmd)
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		f.mu.Lock()
		failProxy := f.failProxyDeletes && len(f.proxies) > 0
		f.mu.Unlock()
		if failProxy && strings.Contains(p, "artex-egress-") {
			http.Error(w, "delete proxy failed", http.StatusInternalServerError)
			break
		}
		if f.staleProxy && p == "/containers/proxy-1" {
			http.Error(w, "delete stale proxy failed", http.StatusInternalServerError)
			break
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
		if f.staleProxy && p == "/containers/proxy-1/start" {
			http.Error(w, "no such container", http.StatusNotFound)
			break
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

// denyEnvs is the ARTEX_DENY_RULES value of every proxy created so far.
func (f *denyDocker) denyEnvs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, env := range f.proxies {
		v := "(unset)"
		for _, kv := range env {
			if rest, ok := strings.CutPrefix(kv, "ARTEX_DENY_RULES="); ok {
				v = rest
			}
		}
		out = append(out, v)
	}
	return slices.Clone(out)
}

func newDenyBackend(t *testing.T, f *denyDocker) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, f)
	ws, au := t.TempDir(), t.TempDir()
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = au, au
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	return b
}
