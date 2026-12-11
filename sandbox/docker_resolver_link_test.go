package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// resolverDocker is a Docker API for ensureTask on task "r1" with
// ARTEX_TASK_DNS set. It records the binds of each egress proxy it creates.
type resolverDocker struct {
	mu    sync.Mutex
	binds [][]string
}

func newResolverBackend(t *testing.T) (*DockerBackend, *resolverDocker) {
	t.Helper()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: filepath.Join(root, "tasks"),
		AuditRoot:     filepath.Join(root, "audit"),
		TaskDNS:       []string{"192.0.2.53", "192.0.2.54"},
	})
	f := &resolverDocker{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}},
 {"Name":"artex-task-r1","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.25.0.0/16","Gateway":"172.25.0.1"}]}}]`))
		case "GET /networks/artex-task-r1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true,
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "r1"}})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte(`{}`))
		case "POST /containers/create":
			name := r.URL.Query().Get("name")
			if name == "artex-egress-r1" {
				var spec struct{ HostConfig struct{ Binds []string } }
				_ = json.NewDecoder(r.Body).Decode(&spec)
				f.binds = append(f.binds, spec.HostConfig.Binds)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": strings.TrimPrefix(name, "artex-")})
		default: // starts, network connects, removals
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return b, f
}

// resolverBindSource returns the host path the last proxy binds on
// /etc/resolv.conf.
func (f *resolverDocker) resolverBindSource(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.binds) == 0 {
		t.Fatal("no egress proxy was created")
	}
	for _, bind := range f.binds[len(f.binds)-1] {
		if src, ok := strings.CutSuffix(bind, ":/etc/resolv.conf:ro"); ok {
			return src
		}
	}
	t.Fatalf("the proxy binds no resolver file: %q", f.binds[len(f.binds)-1])
	return ""
}

// The task's proxy runs as 10001 with the task's audit directory mounted
// read-write, and that directory is its own. The runner (root) used to write
// the resolver file there by name and bind it by path: with a link planted at
// that name, the runner wrote through it, and Docker would bind whatever the
// link named. The file now lives where no task's proxy can write.
func TestEnsureTaskResolverFileIsOutOfTheProxysReach(t *testing.T) {
	b, f := newResolverBackend(t)
	auditDir := b.localAuditDir("r1")
	if err := os.MkdirAll(auditDir, 0o775); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(victim, []byte("host content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// What a proxy can do in its own audit directory.
	if err := os.Symlink(victim, filepath.Join(auditDir, "resolv.conf")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}

	if _, err := b.ensureTask(context.Background(), "r1", nil, nil); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "host content\n" {
		t.Fatalf("the runner wrote through the link: the linked file now holds %q (%v)", got, err)
	}
	src := f.resolverBindSource(t)
	if rel, err := filepath.Rel(auditDir, src); err != nil || !strings.HasPrefix(rel, "..") {
		t.Fatalf("the resolver file %s is bound from the task's audit directory %s, which its proxy writes", src, auditDir)
	}
	fi, err := os.Lstat(src)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the bound resolver file %s is not a regular file: %v %v", src, fi, err)
	}
	want := "nameserver 192.0.2.53\nnameserver 192.0.2.54\noptions edns0\n"
	if got, _ := os.ReadFile(src); string(got) != want {
		t.Fatalf("resolver file = %q, want %q", got, want)
	}
	if fi.Mode().Perm()&0o004 == 0 {
		t.Fatalf("the proxy (10001) cannot read the resolver file: mode %v", fi.Mode())
	}
}
