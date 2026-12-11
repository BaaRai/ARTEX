package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestHostPathUnderMount(t *testing.T) {
	vol := func(dst, src string) dockerMount {
		return dockerMount{Type: "volume", Name: "data", Source: src, Destination: dst}
	}
	bind := func(dst, src string) dockerMount {
		return dockerMount{Type: "bind", Source: src, Destination: dst}
	}
	tests := []struct {
		name       string
		local      string
		mounts     []dockerMount
		mountpoint string
		want       string
		wantOK     bool
		wantLookup string
	}{
		{
			name:   "exact bind",
			local:  "/app/data/tasks",
			mounts: []dockerMount{bind("/app/data/tasks", "/host/tasks")},
			want:   "/host/tasks",
			wantOK: true,
		},
		{
			name:   "volume parent",
			local:  "/app/data/tasks",
			mounts: []dockerMount{vol("/app/data", "/vol/_data")},
			want:   "/vol/_data/tasks",
			wantOK: true,
		},
		{
			name:   "deepest wins",
			local:  "/app/data/tasks",
			mounts: []dockerMount{vol("/app/data", "/vol/_data"), bind("/app/data/tasks", "/host/tasks")},
			want:   "/host/tasks",
			wantOK: true,
		},
		{
			name:   "sibling is not a prefix",
			local:  "/app/data/tasks2",
			mounts: []dockerMount{vol("/app/data/tasks", "/vol/_data")},
			wantOK: false,
		},
		{
			name:   "partial segment is not a prefix",
			local:  "/app/data/tasks",
			mounts: []dockerMount{vol("/app/data/tasksX", "/vol/_data")},
			wantOK: false,
		},
		{
			name:   "deeper destination does not match",
			local:  "/app/data",
			mounts: []dockerMount{vol("/app/data/data", "/vol/_data")},
			wantOK: false,
		},
		{
			name:   "trailing slashes normalize",
			local:  "/app/data/tasks/",
			mounts: []dockerMount{vol("/app/data/", "/vol/_data")},
			want:   "/vol/_data/tasks",
			wantOK: true,
		},
		{
			name:       "volume mountpoint fallback",
			local:      "/app/data/tasks",
			mounts:     []dockerMount{vol("/app/data", "")},
			mountpoint: "/vol/_data",
			want:       "/vol/_data/tasks",
			wantOK:     true,
			wantLookup: "data",
		},
		{
			name:   "no mount",
			local:  "/app/data/tasks",
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var lookedUp string
			got, ok := hostPathUnderMount(tt.local, tt.mounts, func(name string) string {
				lookedUp = name
				return tt.mountpoint
			})
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && got != path.Join(tt.want) {
				t.Fatalf("path = %q, want %q", got, path.Join(tt.want))
			}
			if lookedUp != tt.wantLookup {
				t.Fatalf("mountpoint lookup = %q, want %q", lookedUp, tt.wantLookup)
			}
		})
	}
}

func TestApiVersionAtLeast(t *testing.T) {
	tests := []struct {
		version string
		min     string
		want    bool
	}{
		{"1.44", "1.45", false},
		{"1.45", "1.45", true},
		{"1.45.0", "1.45", true},
		{"1.56.1+", "1.45", true},
		{"2.0", "1.45", true},
		{"garbage", "1.45", false},
		{"", "1.45", false},
	}
	for _, tt := range tests {
		if got := apiVersionAtLeast(tt.version, tt.min); got != tt.want {
			t.Errorf("apiVersionAtLeast(%q, %q) = %v, want %v", tt.version, tt.min, got, tt.want)
		}
	}
}

func TestMountPlan(t *testing.T) {
	volume := dockerMount{Type: "volume", Name: "artex_data", Source: "/vol/_data", Destination: "/app/data"}

	t.Run("volume with subpath support", func(t *testing.T) {
		plan := mountPlan(volume, "/vol/_data/tasks/1", "/workspace", "tasks/1", "1.56")
		if _, ok := plan["Binds"]; ok {
			t.Fatalf("plan has Binds: %v", plan)
		}
		mounts, ok := plan["Mounts"].([]map[string]any)
		if !ok || len(mounts) != 1 {
			t.Fatalf("Mounts = %#v", plan["Mounts"])
		}
		m := mounts[0]
		if m["Type"] != "volume" || m["Source"] != "artex_data" || m["Target"] != "/workspace" {
			t.Fatalf("mount = %#v", m)
		}
		opts, _ := m["VolumeOptions"].(map[string]any)
		if opts["Subpath"] != "tasks/1" {
			t.Fatalf("subpath = %#v", opts)
		}
	})

	t.Run("volume without subpath support binds mountpoint", func(t *testing.T) {
		plan := mountPlan(volume, "/vol/_data/tasks/1", "/workspace", "tasks/1", "1.44")
		if _, ok := plan["Mounts"]; ok {
			t.Fatalf("plan has Mounts: %v", plan)
		}
		binds, _ := plan["Binds"].([]string)
		if len(binds) != 1 || binds[0] != "/vol/_data/tasks/1:/workspace:rw" {
			t.Fatalf("Binds = %v", plan["Binds"])
		}
	})

	t.Run("bind stays a bind", func(t *testing.T) {
		plan := mountPlan(dockerMount{Type: "bind", Source: "/host", Destination: "/app/data"}, "/host/tasks/1", "/workspace", "tasks/1", "1.56")
		binds, _ := plan["Binds"].([]string)
		if len(binds) != 1 || binds[0] != "/host/tasks/1:/workspace:rw" {
			t.Fatalf("Binds = %v", plan["Binds"])
		}
	})
}

// TestDockerResolveVolumeMounts proves the runner mounts task data out of the
// backing volume's subpath when the daemon supports it, and out of the volume's
// mountpoint otherwise.
func TestDockerResolveVolumeMounts(t *testing.T) {
	root := t.TempDir()
	volumeDest := filepath.Join(root, "volume")
	mountpoint := filepath.Join(root, "mountpoint")
	cfg := DockerConfig{
		WorkspaceRoot: filepath.Join(volumeDest, "tasks"),
		AuditRoot:     filepath.Join(volumeDest, "egress-audit"),
	}

	apiVersion := "1.56"
	var mu sync.Mutex
	specs := map[string]map[string]any{}

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(map[string]string{"ApiVersion": apiVersion})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Mounts": []dockerMount{{
				Type:        "volume",
				Name:        "artex_data",
				Destination: volumeDest,
			}}})
		case r.Method == http.MethodGet && r.URL.Path == "/volumes/artex_data":
			_ = json.NewEncoder(w).Encode(map[string]string{"Mountpoint": mountpoint})
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"Name":   DefaultEgressNet,
					"Driver": "bridge",
					"IPAM": map[string]any{"Config": []map[string]string{
						{"Subnet": "172.31.0.0/24", "Gateway": "172.31.0.1"},
					}},
				},
				{
					"Name":   DefaultTaskNetPrefix + "1",
					"Driver": "bridge",
					"IPAM": map[string]any{"Config": []map[string]string{
						{"Subnet": "172.32.0.0/24", "Gateway": "172.32.0.1"},
					}},
				},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "1"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec struct {
				HostConfig map[string]any `json:"HostConfig"`
			}
			if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			specs[name] = spec.HostConfig
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": name + "-id"})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	newBackend := func(cfg DockerConfig) *DockerBackend {
		b := NewDockerBackend(cfg)
		tr := b.http.Transport.(*http.Transport)
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
		}
		t.Cleanup(tr.CloseIdleConnections)
		return b
	}

	subpath := func(t *testing.T, host map[string]any, target, wantSubpath string) {
		t.Helper()
		if _, ok := host["Binds"]; ok {
			t.Fatalf("unexpected Binds: %v", host["Binds"])
		}
		mounts, ok := host["Mounts"].([]any)
		if !ok || len(mounts) != 1 {
			t.Fatalf("Mounts = %#v", host["Mounts"])
		}
		m, _ := mounts[0].(map[string]any)
		if m["Type"] != "volume" || m["Source"] != "artex_data" || m["Target"] != target {
			t.Fatalf("mount = %#v", m)
		}
		opts, _ := m["VolumeOptions"].(map[string]any)
		if opts["Subpath"] != wantSubpath {
			t.Fatalf("subpath = %#v, want %q", opts, wantSubpath)
		}
	}

	t.Run("volume subpath mount", func(t *testing.T) {
		if _, err := newBackend(cfg).ensureTask(context.Background(), "1", nil, nil); err != nil {
			t.Fatalf("ensureTask: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		subpath(t, specs["artex-worker-1"], "/workspace", "tasks/1")
		subpath(t, specs["artex-egress-1"], "/audit", "egress-audit/1")
	})

	t.Run("old daemon binds the mountpoint", func(t *testing.T) {
		apiVersion = "1.44"
		if _, err := newBackend(cfg).ensureTask(context.Background(), "1", nil, nil); err != nil {
			t.Fatalf("ensureTask: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		host := specs["artex-worker-1"]
		if _, ok := host["Mounts"]; ok {
			t.Fatalf("unexpected Mounts: %v", host["Mounts"])
		}
		binds, _ := host["Binds"].([]any)
		want := path.Join(filepath.ToSlash(mountpoint), "tasks", "1") + ":/workspace:rw"
		if len(binds) != 1 || binds[0] != want {
			t.Fatalf("Binds = %v, want %q", binds, want)
		}
		auditBinds, _ := specs["artex-egress-1"]["Binds"].([]any)
		wantAudit := path.Join(filepath.ToSlash(mountpoint), "egress-audit", "1") + ":/audit:rw"
		if len(auditBinds) != 1 || auditBinds[0] != wantAudit {
			t.Fatalf("audit Binds = %v, want %q", auditBinds, wantAudit)
		}
	})

	t.Run("unmounted root fails closed", func(t *testing.T) {
		mu.Lock()
		specs = map[string]map[string]any{}
		mu.Unlock()
		unmounted := DockerConfig{
			WorkspaceRoot: filepath.Join(root, "elsewhere", "tasks"),
			AuditRoot:     filepath.Join(root, "elsewhere", "egress-audit"),
		}
		_, err := newBackend(unmounted).ensureTask(context.Background(), "1", nil, nil)
		if !errors.Is(err, errUnmountedRoot) {
			t.Fatalf("ensureTask error = %v, want errUnmountedRoot", err)
		}
		if strings.Contains(err.Error(), root) {
			t.Fatalf("error leaks a host path: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(specs) != 0 {
			t.Fatalf("containers created despite unresolved mount: %v", specs)
		}
	})
}

// TestApiVersionRetriesAfterFailure proves a transient GET /version failure is
// not cached: the next mount attempt asks again and caches the success.
func TestApiVersionRetriesAfterFailure(t *testing.T) {
	attempts := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/version" {
			http.NotFound(w, r)
			return
		}
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"ApiVersion": "1.56"})
	}))
	t.Cleanup(fake.Close)

	b := NewDockerBackend(DockerConfig{SocketPath: filepath.Join(t.TempDir(), "docker.sock")})
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)

	ctx := context.Background()
	if got := b.dockerAPIVersion(ctx); got != "" {
		t.Fatalf("first version = %q, want \"\"", got)
	}
	if got := b.dockerAPIVersion(ctx); got != "1.56" {
		t.Fatalf("retried version = %q, want 1.56", got)
	}
	if got := b.dockerAPIVersion(ctx); got != "1.56" {
		t.Fatalf("cached version = %q, want 1.56", got)
	}
	if attempts != 2 {
		t.Fatalf("version attempts = %d, want 2", attempts)
	}
}
